// -*- mode: Bluespec; -*-
//
// Mutation tests for surb_timing.qnt. Each module moves one constant to the
// nearest value that breaks the property named next to it, so the list is also
// the table of what the RFC can still afford. SET_BACK is a bug in the code,
// the rest are changes to the RFC.

/// Windows one second shorter. Must break P9_everyNodeAccepts.
module m01_tolerance899 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 899, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Senders move to the next epoch one second later. Must break P9_everyNodeAccepts.
module m02_lead599 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 599, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Senders move to the next epoch 61 s earlier. Must break P9_everyNodeAccepts.
module m03_lead661 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 661, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Clocks one second worse than SW-028. Must break P9_everyNodeAccepts.
module m04_skew121 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 121,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Routes one second longer. Must break P9_everyNodeAccepts.
module m05_route541 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 541, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// The 600 s that SW-084 allowed before the wait of SW-048. Must break P9_everyNodeAccepts.
module m06_route600 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 600, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// The mailbox holds one second longer. Must break P9_everyNodeAccepts.
module m07_hold121 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 121, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Links and queues take one second more. Must break P9_everyNodeAccepts.
module m08_link61 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 61, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Waits measured on the system clock, against SW-028: it goes from +120 to -120 meanwhile. Must break P9_everyNodeAccepts.
module m09_wallClockHold {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 240, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Reply keys 101 s shorter. Must break P10_keysOutliveQueue.
module m10_keys10699 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10699, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// The hour that SW-038 allowed before. Must break P10_keysOutliveQueue.
module m11_keys3600 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 3600, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// A queue of 202 frames, two more. Must break P10_keysOutliveQueue.
module m12_queue202 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 202,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// A frame every 52.501 s downstream. Must break P10_keysOutliveQueue.
module m13_downlink52501 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52501, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}

/// Retries from 2271 s: an eighth SURB becomes pending. Must break P13_sevenPendingAtMost.
module m14_retry2271 {
  import surb_retries(RETRY_MIN = 2271, RETRY_MAX = 7200, REPLY_KEYS = 10800).* from "./surb_timing"
}

/// Retries up to 12301 s: keys may expire before the retry. Must break P13_retryBeforeExpiry.
module m15_retry12301 {
  import surb_retries(RETRY_MIN = 2400, RETRY_MAX = 12301, REPLY_KEYS = 10800).* from "./surb_timing"
}

/// Cutoff one second tighter: an honest request is refused. Must break P9_everyNodeAccepts.
module m16_cutoff239 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 239).* from "./surb_timing"
}

/// Cutoff one second wider. Must break P_alone240 and P_answeredMayBeHonest.
module m17_cutoff241 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 241).* from "./surb_timing"
}

/// Cutoff so wide that the first mix back may refuse. Must break P_firstMixAccepts.
module m18_cutoff481 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 481).* from "./surb_timing"
}

/// Cutoff one second wider, exact clocks. Must break P_exactAlone300.
module m19_exactCutoff241 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 600, SKEW = 0,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 0, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 241).* from "./surb_timing"
}

/// Senders move one second later, exact clocks. Must break P_exactHonestLeaveBefore60.
module m20_exactLead599 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 599, SKEW = 0,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 0, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 240).* from "./surb_timing"
}

/// Senders move to the next epoch one second earlier. Must break P_neverBeforeHonest.
module m21_lead601 {
  import surb_timing(EPOCH_SECONDS = 3600, EPOCH_TOLERANCE_SECONDS = 900, SENDER_LEAD_SECONDS = 601, SKEW = 120,
    ROUTE_MAX = 540, HOLD_MAX = 120, LINK_MARGIN = 60, QUEUE_MAX = 200,
    DOWNLINK_MS = 52000, REPLY_KEYS = 10800, SET_BACK = 0, REQUEST_CUTOFF = 900).* from "./surb_timing"
}
