// -*- mode: Bluespec; -*-
//
// Time budget of a round trip through a SURB: RFC 0001 sections 5.1, 5.4, 6.5
// and 10 (SW-020, SW-021, SW-028, SW-038, SW-048, SW-081, SW-084, SW-088).
//
// `surb_timing` follows one request of any second of two epochs: three mixes,
// the mailbox and its hold, three mixes back, the gateway, its queue, the
// client. Every clock is off by its own amount, chosen again at each reading.
// Times are integers in seconds, milliseconds rounded up, so a margin of 1 is
// the last second that works. The invariants are linear arithmetic: Apalache
// (`verify`) covers every second, skew and delay at once. A random walk (`step`)
// almost never meets a boundary, so `latest` and `earliest` walk along the two extremes; they find
// the mutants, they prove nothing.
//
// `surb_retries` counts the SURBs that one DEPOSIT, ACK_DELETE or EPOCH_SYNC may
// have pending. A FETCH has no timer (SW-088) and is not covered.
//
// Left out: how delays are drawn (only their limits), restarted nodes (they
// refuse open epochs, SW-042), DIR frames (own instants, SW-087).
module surb_timing {
  const EPOCH_SECONDS: int
  const EPOCH_TOLERANCE_SECONDS: int
  const SENDER_LEAD_SECONDS: int
  /// SW-028: error of each clock, both ways.
  const SKEW: int
  /// SW-084: sum of the three delays of one route.
  const ROUTE_MAX: int
  /// SW-048: longest wait of a response at the mailbox.
  const HOLD_MAX: int
  /// Links, pools and processing of one whole round trip.
  const LINK_MARGIN: int
  /// SW-081: frames per connection, and milliseconds between two of them.
  const QUEUE_MAX: int
  const DOWNLINK_MS: int
  /// SW-038: life of the reply keys after the end of the window.
  const REPLY_KEYS: int
  /// How far a clock may be set back during a wait that is measured on it.
  /// Zero, because SW-028 requires a monotonic clock for waits.
  const SET_BACK: int

  /// 1 to 3: mixes in, 4: mailbox, 5 to 7: mixes back, 8: gateway, 9: client.
  /// 0: sent, -1: not sent yet.
  type Trip = {
    place: int, at: int, clock: int, epoch: int,
    routeLeft: int, linkLeft: int,
    // False once the adversary has delayed the frame beyond the budget.
    honest: bool,
  }
  var trip: Trip

  /// Any epoch but the first ones; two of them are covered.
  pure val FIRST = 10 * EPOCH_SECONDS
  pure def windowStart(e: int): int = e * EPOCH_SECONDS - EPOCH_TOLERANCE_SECONDS
  pure def windowEnd(e: int): int = (e + 1) * EPOCH_SECONDS + EPOCH_TOLERANCE_SECONDS

  action init = trip' = { place: -1, at: 0, clock: 0, epoch: 0, routeLeft: ROUTE_MAX,
                          linkLeft: LINK_MARGIN, honest: true }

  /// The node at the current place takes the frame (SW-020).
  val accepted = windowStart(trip.epoch) <= trip.clock and trip.clock < windowEnd(trip.epoch)

  /// The client sends when its own clock shows `second` (SW-021).
  action depart(second: int, skew: int): bool = all {
    trip.place == -1,
    trip' = { ...trip, place: 0, at: second - skew, clock: second,
              epoch: (second + SENDER_LEAD_SECONDS) / EPOCH_SECONDS },
  }

  /// Longest wait at the current place before the next link.
  val longest = if (trip.place == 0) 0 else if (trip.place == 4) HOLD_MAX + SET_BACK
                else trip.routeLeft
  /// Waits, crosses a link, and is opened by the next node.
  action hop(wait: int, link: int, skew: int): bool = all {
    trip.place == 0 or accepted, trip.place >= 0, trip.place < 8,
    val t = trip.at + wait + link
    trip' = { ...trip, place: trip.place + 1, at: t, clock: t + skew,
              linkLeft: trip.linkLeft - link,
              routeLeft: if (trip.place == 4) ROUTE_MAX
                         else if (trip.place == 0) trip.routeLeft else trip.routeLeft - wait },
  }
  /// The adversary keeps the frame and delivers it to the mailbox or to the
  /// gateway at any instant that node still accepts.
  action delayed(nodeClock: int, skew: int): bool = all {
    trip.place == 3 or trip.place == 7, accepted, nodeClock - skew >= trip.at,
    trip' = { ...trip, place: trip.place + 1, at: nodeClock - skew, clock: nodeClock,
              routeLeft: ROUTE_MAX, honest: false },
  }
  /// `ahead` frames go first, then the reply takes its turn and its last link.
  action queue(ahead: int, part: int, link: int, skew: int): bool = all {
    trip.place == 8, accepted,
    val t = trip.at + (ahead * DOWNLINK_MS + part + 999) / 1000 + link
    trip' = { ...trip, place: 9, at: t, clock: t + skew },
  }

  /// Everything within the limits.
  action step = {
    nondet skew = (-SKEW).to(SKEW).oneOf()
    any {
      nondet second = FIRST.to(FIRST + 2 * EPOCH_SECONDS - 1).oneOf()
      depart(second, skew),
      nondet wait = 0.to(longest).oneOf()
      nondet link = 0.to(trip.linkLeft).oneOf()
      hop(wait, link, skew),
      nondet clock = windowStart(trip.epoch).to(windowEnd(trip.epoch) - 1).oneOf()
      delayed(clock, skew),
      nondet ahead = 0.to(QUEUE_MAX - 1).oneOf()
      nondet part = 0.to(DOWNLINK_MS).oneOf()
      nondet link = 0.to(LINK_MARGIN).oneOf()
      queue(ahead, part, link, skew),
    }
  }
  /// Last second of an epoch, client behind, longest waits, everyone else ahead.
  action latest = any {
    depart(FIRST + EPOCH_SECONDS - SENDER_LEAD_SECONDS - 1, -SKEW),
    nondet link = Set(0, trip.linkLeft).oneOf()
    hop(longest, link, SKEW),
    delayed(windowEnd(trip.epoch) - 1, -SKEW),
    queue(QUEUE_MAX - 1, DOWNLINK_MS, LINK_MARGIN, SKEW),
  }
  /// First second of an epoch, client ahead, no waits, everyone else behind.
  action earliest = any {
    depart(FIRST + EPOCH_SECONDS - SENDER_LEAD_SECONDS, SKEW),
    hop(0, 0, -SKEW),
  }

  // --- Properties ------------------------------------------------------
  val opened = trip.honest and trip.place >= 1 and trip.place <= 8
  /// SW-020, SW-021: each of the eight openings of an honest round
  /// trip falls inside the window of the node that does it.
  val P9_everyNodeAccepts = opened implies accepted
  /// SW-038: a reply the gateway accepted, however late, finds its
  /// keys after the longest queue.
  val P10_keysOutliveQueue = trip.place == 9 implies
    trip.clock < windowEnd(trip.epoch) + REPLY_KEYS
  /// Section 5.1: a first send of an epoch has 60 s to spare.
  val P9_earlyMargin60 = opened implies trip.clock >= windowStart(trip.epoch) + 60
  /// At one frame every 52 s, the 101st second is there, the 102nd is not.
  val P10_margin101 = trip.place == 9 implies
    trip.clock + 100 < windowEnd(trip.epoch) + REPLY_KEYS

  /// The same at 52.364 s: the 28th second is there, the 29th is not.
  val P10_margin28 = trip.place == 9 implies
    trip.clock + 27 < windowEnd(trip.epoch) + REPLY_KEYS

  // --- Limits: one second more than the exact margin --------------------
  /// After the links have used LINK_MARGIN, nothing is left at the late end.
  val L9_lateMargin2 = opened implies trip.clock + 1 < windowEnd(trip.epoch)
  val L9_earlyMargin61 = opened implies trip.clock >= windowStart(trip.epoch) + 61
  val L10_margin102 = trip.place == 9 implies
    trip.clock + 101 < windowEnd(trip.epoch) + REPLY_KEYS

  val L10_margin29 = trip.place == 9 implies
    trip.clock + 28 < windowEnd(trip.epoch) + REPLY_KEYS
  /// Beyond the budget, a request the mailbox still accepts runs, and its reply
  /// may miss the window at the next mix: executed, never answered.
  val L9_acceptedIsAnswered = trip.place > 4 implies accepted

  // --- Witnesses --------------------------------------------------------
  val W_lastSecondAtGateway = not(opened and trip.place == 8 and trip.clock == windowEnd(trip.epoch) - 1)
  val W_beforeEpochStarts = not(opened and trip.clock < trip.epoch * EPOCH_SECONDS)
  val W_delivered = trip.place < 9
  val W_deliveredAfterDelay = not(trip.place == 9 and not(trip.honest))
}

/// SURBs of one command with a timer, every reply lost: a retry follows
/// RETRY_MIN to RETRY_MAX after the try before it (SW-088), on the client's clock.
module surb_retries {
  const RETRY_MIN: int
  const RETRY_MAX: int
  const REPLY_KEYS: int
  pure val TRIES = 9
  pure val FIRST = 36000

  pure def expires(t: int): int = ((t + 600) / 3600 + 1) * 3600 + 900 + REPLY_KEYS

  /// Instants of the tries, newest first, and how many exist.
  var tries: { times: List[int], now: int }
  /// Tries whose keys are still in `pending`.
  val pending = tries.times.foldl(0, (n, t) => if (tries.now < expires(t)) n + 1 else n)

  action try(at: int): bool = all {
    tries.times.length() < TRIES,
    tries' = { times: tries.times.append(at), now: at },
  }
  action init = {
    nondet at = FIRST.to(FIRST + 3599).oneOf()
    tries' = { times: [at], now: at }
  }
  action step = {
    nondet gap = RETRY_MIN.to(RETRY_MAX).oneOf()
    try(tries.now + gap)
  }
  /// From the first second of an epoch, always the shortest gap.
  action fastest = if (tries.times == [FIRST + 3000]) try(tries.now + RETRY_MIN)
    else if (tries.times.length() == 1) tries' = { times: [FIRST + 3000], now: FIRST + 3000 }
    else try(tries.now + RETRY_MIN)
  /// From the last second of an epoch, always the longest gap.
  action slowest = if (tries.times == [FIRST + 2999]) try(tries.now + RETRY_MAX)
    else if (tries.times.length() == 1) tries' = { times: [FIRST + 2999], now: FIRST + 2999 }
    else try(tries.now + RETRY_MAX)

  /// SW-038, SW-088: at most seven SURBs of a DEPOSIT, ACK_DELETE or EPOCH_SYNC
  /// are pending together.
  val P13_sevenPendingAtMost = pending <= 7
  /// When such a retry leaves, the reply to the try before it can still be used:
  /// its keys never expire first.
  val P13_retryBeforeExpiry = tries.times.length() == 2 implies pending == 2
  val W_sevenPending = pending < 7
}

module timing {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600,
    SKEW = 120, ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0).*
}

/// SW-081 taken exactly: 1.25 times the mean of one gateway's process is one
/// frame every 52.364 s, not 52. A whole queue takes 10,472.8 s, which leaves
/// 27.2 s instead of 100.
module timing_exact {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600,
    SKEW = 120, ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52364, REPLY_KEYS = 10800, SET_BACK = 0).*
}

module retries {
  import surb_retries(RETRY_MIN = 2400, RETRY_MAX = 7200, REPLY_KEYS = 10800).*
}
