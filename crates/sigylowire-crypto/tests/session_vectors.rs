//! `session_v1`: a whole conversation through `Session` with real cryptography,
//! byte for byte, and single envelopes with their outcome. The format is in the
//! documentation of `vectors/generate_session.py`, which knows nothing of this code.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod support;

use std::{collections::HashMap, convert::Infallible};

use rand_core::{Rng, SeedableRng};
use sigylomail_client::session::{
    AuthHash, ChainKey, Change, DhPublic, DhSecret, DhShared, DiffieHellman, Effect,
    HandshakeSecrets, InvitationKeys, KemCiphertext, KemField, KemPublic, KemSeed, KemShared,
    OobSecret, Plaintext, ReceiveError, Record, Refusal, ReplierKeys, RootContext, RootKey,
    RootSecrets, Session, SessionKem, SessionKeySchedule, SessionStore, TranscriptHash,
    VerifiedBlock,
};
use sigylowire_core::SlotDay;
use sigylowire_crypto::ClientSuite;
use support::{Script, Vectors, sha256};
use zeroize::Zeroizing;

const DIVERGED: ReceiveError = ReceiveError::Refused(Refusal::Diverged);

/// Alice's block is made on this day.
const MADE: u32 = 99;
/// Events of the script before the first message arrives.
const BEFORE_ALICE: usize = 3;

fn vectors() -> Vectors {
    Vectors::parse(include_str!("vectors/session_v1.txt"))
}

fn day(number: u32) -> SlotDay {
    SlotDay::new(number)
}

/// Byte i of message n of step s.
fn text(step: u8, n: u8) -> [u8; 4_096] {
    std::array::from_fn(|i| ((7 * i + 31 * usize::from(step) + usize::from(n) + 3) % 251) as u8)
}

fn plaintext(bytes: [u8; 4_096]) -> Plaintext {
    Plaintext::new(Zeroizing::new(bytes))
}

fn secret(vectors: &Vectors, name: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(vectors.array(name))
}

/// The named inputs, one after the other. What is left when they are all used
/// must be nothing.
fn script(vectors: &Vectors, names: &[&str]) -> Script {
    Script(names.iter().flat_map(|name| vectors.bytes(name).to_vec()).collect())
}

/// What one client has saved.
#[derive(Clone, Default)]
struct Disk {
    state: Vec<u8>,
    flows: Option<([u8; 32], [u8; 32])>,
}

impl Disk {
    fn session(&self) -> Session {
        Session::import(&Record::new(Zeroizing::new(self.state.clone().into()))).unwrap()
    }
}

impl SessionStore for Disk {
    type Error = Infallible;

    fn commit(&mut self, change: Change<'_>) -> Result<(), Infallible> {
        self.state = change.state.as_bytes().to_vec();
        match change.effect {
            Effect::Replied { th, flow_seed, .. } | Effect::Accepted { th, flow_seed, .. } => {
                self.flows = Some((*th.as_bytes(), *flow_seed.as_bytes()));
            }
            Effect::Sent { .. }
            | Effect::Received { .. }
            | Effect::DepositedAgain { .. }
            | Effect::NewDay => {}
        }
        Ok(())
    }
}

fn invitation(vectors: &Vectors) -> InvitationKeys {
    let mut inputs = script(vectors, &["IK_A.private", "PK_A.private", "ek_A.d", "ek_A.z"]);
    let keys = InvitationKeys::generate(&ClientSuite, day(MADE), &mut inputs);
    assert_eq!(inputs.0, []);
    keys
}

fn auth(vectors: &Vectors) -> AuthHash {
    AuthHash::new(vectors.array("auth_hash"))
}

fn oob(vectors: &Vectors) -> OobSecret {
    OobSecret::new(secret(vectors, "oob_secret"))
}

/// The script, played to the end.
struct Conversation {
    /// By step and position.
    envelopes: HashMap<(u8, u8), Vec<u8>>,
    /// Bruno's disk and Alice's, after each number of events.
    moments: Vec<[Disk; 2]>,
}

fn play(vectors: &Vectors) -> Conversation {
    let mut disks = [Disk::default(), Disk::default()];
    let mut envelopes = HashMap::new();
    let mut moments = vec![disks.clone()];
    let mut inputs = script(vectors, &["IK_B.private", "EK_B.private"]);
    let mut replier = Some(ReplierKeys::generate(&ClientSuite, &mut inputs));
    assert_eq!(inputs.0, []);
    let invitation = invitation(vectors);
    for event in vectors.bytes("script").chunks(4) {
        let [kind, step, n, today] = event.try_into().unwrap();
        let today = day(u32::from(today));
        if kind == 0 {
            let disk = &mut disks[usize::from(step % 2)];
            let rnd = format!("step{step}.msg{n}.rnd");
            let input = |name: &str| format!("step{step}.{name}");
            let names = match (n, step) {
                (0, 0) => vec![input("m"), input("R.private"), rnd],
                (0, _) if step % 2 == 1 => vec![input("R.private"), input("d"), input("z"), rnd],
                (0, _) => vec![input("R.private"), input("m"), rnd],
                _ => vec![rnd],
            };
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let mut inputs = script(vectors, &names);
            let text = plaintext(text(step, n));
            let envelope = if let Some(keys) = replier.take() {
                let block = invitation.block().clone();
                let block = VerifiedBlock::assume_verified(block, auth(vectors));
                let oob = oob(vectors);
                let reply =
                    Session::reply(&ClientSuite, keys, &block, oob, &text, today, &mut inputs);
                reply.unwrap().commit(disk).unwrap().1
            } else {
                let mut session = disk.session();
                session.new_day(today, disk).unwrap();
                let outgoing = session.send(&ClientSuite, &text, &mut inputs).unwrap();
                outgoing.commit(disk).unwrap()
            };
            assert_eq!(inputs.0, [], "step {step}, message {n}: inputs left over");
            envelopes.insert((step, n), envelope.as_bytes().to_vec());
        } else {
            let disk = &mut disks[usize::from(1 - step % 2)];
            let wire = &envelopes[&(step, n)];
            let received = receive(vectors, &invitation, disk, wire, today);
            assert!(received == Ok(text(step, n)), "step {step}, message {n}");
        }
        moments.push(disks.clone());
    }
    Conversation { envelopes, moments }
}

/// Delivers an envelope to whoever has saved `disk`, starting the session if there
/// is none. The new day comes first.
fn receive(
    vectors: &Vectors,
    invitation: &InvitationKeys,
    disk: &mut Disk,
    wire: &[u8],
    today: SlotDay,
) -> Result<[u8; 4_096], ReceiveError> {
    let received = if disk.state.is_empty() {
        let (auth, oob) = (auth(vectors), oob(vectors));
        let keys = InvitationKeys::import(&invitation.export()).unwrap();
        let new = Session::accept(&ClientSuite, keys, &auth, &oob, wire, today)
            .map_err(|refused| refused.error)?;
        new.commit(disk).unwrap().1
    } else {
        let mut session = disk.session();
        session.new_day(today, disk).unwrap();
        session.receive(&ClientSuite, wire)?.commit(disk).unwrap()
    };
    Ok(*received.as_bytes())
}

/// SW-110, SW-111, SW-113, SW-115, SW-116.
#[test]
fn the_script_gives_the_same_envelopes_byte_for_byte() {
    let vectors = vectors();
    let block = invitation(&vectors).block().encode();
    assert_eq!(sha256(&block[..]), vectors.array("block_sha256"));
    let conversation = play(&vectors);
    assert_eq!(conversation.envelopes.len(), 14);
    for ((step, n), envelope) in &conversation.envelopes {
        let message = |name: &str| vectors.bytes(&format!("step{step}.msg{n}.{name}"));
        assert_eq!(envelope[8..12], *message("pn"), "pn of {step}, {n}");
        assert_eq!(envelope[16..48], *message("fresh"), "fresh of {step}, {n}");
        assert_eq!(envelope[48..80], *vectors.bytes(&format!("step{step}.R.public")));
        let kem = sha256(&envelope[80..1_712]);
        assert_eq!(kem[..], *vectors.bytes(&format!("step{step}.kem_sha256")));
        assert_eq!(sha256(envelope)[..], *message("envelope_sha256"), "all of {step}, {n}");
    }
}

/// SW-111, SW-129.
#[test]
fn both_sides_end_with_the_values_of_the_vectors() {
    let vectors = vectors();
    let conversation = play(&vectors);
    let [bruno, alice] = conversation.moments.last().unwrap();
    let flows = Some((vectors.array("th"), vectors.array("flow_seed")));
    for (disk, name) in [(bruno, "bruno"), (alice, "alice")] {
        assert_eq!(disk.flows, flows);
        let session = disk.session();
        assert_eq!(*session.transcript_hash().as_bytes(), vectors.array("th"));
        let recovery = u32::from_be_bytes(vectors.array(&format!("{name}.recovery_day")));
        assert_eq!(session.recovery_day(), day(recovery), "{name}");
    }
}

/// SW-111: the same values one derivation at a time, to say where a difference is.
#[test]
fn the_handshake_gives_every_intermediate_value() {
    let vectors = vectors();
    let private = |name: &str| DhSecret::new(secret(&vectors, name));
    let public = |name: &str| {
        let mut inputs = script(&vectors, &[name]);
        ClientSuite.generate_dh(&mut inputs).1
    };
    let agree =
        |ours: &str, theirs: &str| ClientSuite.agree(&private(ours), &public(theirs)).unwrap();
    let secrets = HandshakeSecrets {
        identity_prekey: agree("IK_B.private", "PK_A.private"),
        ephemeral_identity: agree("EK_B.private", "IK_A.private"),
        ephemeral_prekey: agree("EK_B.private", "PK_A.private"),
        kem: {
            let to = invitation(&vectors).block().kem().clone();
            let mut inputs = script(&vectors, &["step0.m"]);
            ClientSuite.encapsulate(&to, &mut inputs).unwrap().1
        },
    };
    assert_eq!(*secrets.identity_prekey.as_bytes(), vectors.array("dh1"));
    assert_eq!(*secrets.ephemeral_identity.as_bytes(), vectors.array("dh2"));
    assert_eq!(*secrets.ephemeral_prekey.as_bytes(), vectors.array("dh3"));
    assert_eq!(*secrets.kem.as_bytes(), vectors.array("ss_0"));

    let conversation = play(&vectors);
    let kem = KemField::new(conversation.envelopes[&(0, 0)][80..1_712].try_into().unwrap());
    let block = invitation(&vectors);
    let th = ClientSuite.transcript(&auth(&vectors), block.block(), &kem);
    assert_eq!(*th.as_bytes(), vectors.array("th"));
    let (root, flow_seed) = ClientSuite.handshake(&oob(&vectors), secrets, &th).unwrap();
    assert_eq!(*root.as_bytes(), vectors.array("RK_h"));
    assert_eq!(*flow_seed.as_bytes(), vectors.array("flow_seed"));
}

/// SW-113, SW-115.
#[test]
fn every_step_gives_every_intermediate_value() {
    let vectors = vectors();
    let conversation = play(&vectors);
    let field = |step: u8, name: &str| vectors.array::<32>(&format!("step{step}.{name}"));
    let mut root = vectors.array("RK_h");
    let mut previous = ClientSuite.generate_dh(&mut script(&vectors, &["PK_A.private"])).1;
    for step in 0..=5_u8 {
        let kem: [u8; 1_632] = conversation.envelopes[&(step, 0)][80..1_712].try_into().unwrap();
        let ratchet = DhPublic::new(field(step, "R.public"));
        let ours = DhSecret::new(Zeroizing::new(field(step, "R.private")));
        let dh = ClientSuite.agree(&ours, &previous).unwrap();
        assert_eq!(*dh.as_bytes(), field(step, "dh"));
        let secrets = if step >= 2 && step % 2 == 0 {
            let name = |part| format!("step{}.{part}", step - 1);
            let seed = [vectors.bytes(&name("d")), vectors.bytes(&name("z"))].concat();
            let seed = KemSeed::new(Zeroizing::new(seed.try_into().unwrap()));
            let ciphertext = KemCiphertext::new(kem[..1_568].try_into().unwrap());
            let shared = ClientSuite.decapsulate(&seed, &ciphertext);
            assert_eq!(*shared.as_bytes(), field(step, "ss"));
            RootSecrets::Hybrid(dh, KemShared::new(Zeroizing::new(*shared.as_bytes())))
        } else {
            RootSecrets::Classical(DhShared::new(Zeroizing::new(field(step, "dh"))))
        };
        let context = RootContext {
            th: &TranscriptHash::new(vectors.array("th")),
            step: u32::from(step),
            ratchet: &ratchet,
            previous: &previous,
            kem: &KemField::new(kem),
        };
        let before = RootKey::new(Zeroizing::new(root));
        let (after, mut chain) = ClientSuite.root(&before, secrets, &context).unwrap();
        root = field(step, "RK");
        assert_eq!(*after.as_bytes(), root);
        assert_eq!(*chain.as_bytes(), field(step, "CK_0"));
        let messages = (0..).take_while(|n| conversation.envelopes.contains_key(&(step, *n)));
        for n in messages {
            let (next, key): (ChainKey, _) = ClientSuite.chain(&chain).unwrap();
            assert_eq!(*key.as_bytes(), field(step, &format!("msg{n}.mk")));
            chain = next;
        }
        previous = ratchet;
    }
}

/// SW-116, SW-120, SW-123, SW-124, SW-126, SW-127. A forged envelope has a valid
/// tag, so that only the rule named in the file can refuse it.
#[test]
fn every_sample_has_its_outcome() {
    let vectors = vectors();
    let conversation = play(&vectors);
    let invitation = invitation(&vectors);
    for i in 0..20 {
        let byte = |i: u8, name: &str| vectors.bytes(&format!("sample{i}.{name}"))[0];
        let who = usize::from(byte(i, "receiver"));
        let mut disk = conversation.moments[usize::from(byte(i, "at"))][who].clone();
        let today = day(u32::from_be_bytes(vectors.array(&format!("sample{i}.day"))));
        let before = byte(i, "after");
        if before != 0xff {
            let (wire, _) = sample(&vectors, &conversation, before);
            receive(&vectors, &invitation, &mut disk, &wire, today).unwrap();
        }
        let (wire, expected) = sample(&vectors, &conversation, i);
        let received = receive(&vectors, &invitation, &mut disk, &wire, today);
        let deposit_again = byte(i, "reply_due") == 2;
        match byte(i, "outcome") {
            0 => assert_eq!(received.map(|text| sha256(&text)), Ok(expected.unwrap()), "{i}"),
            1 => {
                let refusal = Refusal::Duplicate { deposit_again };
                assert_eq!(received.err(), Some(ReceiveError::Refused(refusal)), "sample {i}");
            }
            _ => assert_eq!(received.err(), Some(DIVERGED), "sample {i}"),
        }
        // Also when an earlier envelope made it due. A refused first message leaves
        // no session to ask.
        let due = !disk.state.is_empty() && disk.session().reply_due();
        assert_eq!(due, byte(i, "reply_due") == 1, "sample {i}");
    }
}

/// The envelope of a sample and, if it can be accepted, the hash of its plaintext.
fn sample(vectors: &Vectors, conversation: &Conversation, i: u8) -> (Vec<u8>, Option<[u8; 32]>) {
    let field = |name: &str| vectors.get(&format!("sample{i}.{name}"));
    if let Some(message) = field("message") {
        let [step, n] = message.try_into().unwrap();
        return (conversation.envelopes[&(step, n)].clone(), Some(sha256(&text(step, n))));
    }
    let start = field("start").unwrap();
    let genuine = conversation.envelopes.get(&(start[7], 0));
    let kem = field("kem").unwrap_or_else(|| &genuine.unwrap()[80..1_712]);
    let wire = [start, kem, &[0; 4_096], field("tag").unwrap()].concat();
    (wire, field("plaintext_sha256").map(|hash| hash.try_into().unwrap()))
}

mod adversary {
    use super::*;

    /// SW-117, SW-121 with real cryptography: one bit in every 13 bytes, and the
    /// bit of `R_s` that X25519 itself ignores. All the bits are in the tests of
    /// the domain.
    #[test]
    fn flipped_bits_are_refused_and_the_genuine_envelope_is_then_accepted() {
        let vectors = vectors();
        let conversation = play(&vectors);
        let invitation = invitation(&vectors);
        // The first message at Alice, step 1 at Bruno, step 2 at Alice.
        for (at, who, step) in [(BEFORE_ALICE, 1, 0), (7, 0, 1), (12, 1, 2)] {
            let mut disk = conversation.moments[at][who].clone();
            let before = disk.state.clone();
            let wire = &conversation.envelopes[&(step, 0)];
            let today = day(104);
            let bits = (0..wire.len()).step_by(13).map(|byte| byte * 8 + byte % 8);
            for bit in bits.chain([79 * 8 + 7, 111 * 8 + 7, 5_839 * 8 + 7]) {
                let mut flipped = wire.clone();
                flipped[bit / 8] ^= 1 << (bit % 8);
                let mut target = disk.clone();
                let outcome = receive(&vectors, &invitation, &mut target, &flipped, today);
                assert_eq!(outcome.err(), Some(DIVERGED), "step {step}, bit {bit}");
                assert_eq!(target.state.is_empty(), before.is_empty());
            }
            let received = receive(&vectors, &invitation, &mut disk, wire, today);
            assert!(received == Ok(text(step, 0)));
        }
    }

    /// SW-120, SW-122 with real cryptography. The order comes from a fixed seed.
    #[test]
    fn a_shuffled_conversation_delivers_every_message_once() {
        let mut dice = chacha20::ChaCha20Rng::from_seed([9; 32]);
        let vectors = vectors();
        let invitation = invitation(&vectors);
        let mut conversation = play(&vectors);
        let [mut bruno, mut alice] = conversation.moments.pop().unwrap();
        let mut in_flight: Vec<(Vec<u8>, [u8; 4_096], bool)> = Vec::new();
        for number in 0..60_u8 {
            let to_alice = dice.next_u32() % 2 == 0;
            let sender = if to_alice { &mut bruno } else { &mut alice };
            let mut session = sender.session();
            let content = text(number, 200);
            let outgoing = session.send(&ClientSuite, &plaintext(content), &mut dice).unwrap();
            let envelope = outgoing.commit(sender).unwrap();
            in_flight.push((envelope.as_bytes().to_vec(), content, to_alice));
            if number % 3 == 0 {
                continue;
            }
            let index = dice.next_u32() as usize % in_flight.len();
            let (wire, content, to_alice) = in_flight.swap_remove(index);
            let receiver = if to_alice { &mut alice } else { &mut bruno };
            let today = day(109);
            let first = receive(&vectors, &invitation, receiver, &wire, today);
            assert!(first == Ok(content), "message {number}");
            let second = receive(&vectors, &invitation, receiver, &wire, today).err();
            assert!(matches!(second, Some(ReceiveError::Refused(Refusal::Duplicate { .. }))));
        }
    }

    /// SW-110: a key pair of the block that fails the modulus check. The other
    /// causes are in the tests of the domain.
    #[test]
    fn a_real_non_canonical_key_in_the_block_gives_no_session() {
        use sigylomail_client::session::{PublicBlock, ReplyError};
        let vectors = vectors();
        let genuine = invitation(&vectors);
        let mut kem = *genuine.block().kem().as_bytes();
        // The first coefficient becomes 3329.
        kem[0] = 0x01;
        kem[1] = kem[1] & 0xf0 | 0x0d;
        let (identity, prekey) = (genuine.block().identity(), genuine.block().prekey());
        let block = PublicBlock::new(identity.clone(), prekey.clone(), KemPublic::new(kem));
        let block = VerifiedBlock::assume_verified(block, auth(&vectors));
        let keys = ReplierKeys::generate(
            &ClientSuite,
            &mut script(&vectors, &["IK_B.private", "EK_B.private"]),
        );
        let mut nothing = Script(Vec::new());
        let (oob, first) = (oob(&vectors), plaintext(text(0, 0)));
        let reply = Session::reply(&ClientSuite, keys, &block, oob, &first, day(100), &mut nothing);
        assert_eq!(reply.err(), Some(ReplyError::InvalidBlock));
    }
}
