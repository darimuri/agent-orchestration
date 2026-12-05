/* Inert C17 source model. Not an authenticator, launcher or runtime protocol.
 * Include only from the disconnected vector artifact. No production main.
 * Fixed network-order framing follows revision-supervisor-protocol.h's
 * no-native-padding discipline, without importing its backend/authority.
 * See HOST_OPERATOR_PRE_NODE_BOOTSTRAP_SOURCE_DESIGN.md for the contract.
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(CHAR_BIT == 8, "HPB model requires eight-bit bytes");
#define HPB_INPUT_SIZE 384U
#define HPB_OUTPUT_SIZE 152U
#define HPB_MISSING UINT32_C(0x1f)

enum hpb_phase {
  HPB_EMPTY, HPB_IDENTITIES_MATCH_MODEL, HPB_REFUSED_MODEL,
  HPB_UNKNOWN_MODEL, HPB_SPENT_MODEL
};
enum hpb_event {
  HPB_OBSERVE_IDENTITY, HPB_REQUIRE_START, HPB_HANDLE_LOST,
  HPB_STABILITY_LOST, HPB_DEADLINE_ELAPSED, HPB_SUPERVISOR_LOST,
  HPB_HANDOFF_FAILED, HPB_CRASH
};
enum hpb_result { HPB_MATCH, HPB_REFUSED, HPB_UNKNOWN };
enum hpb_reason {
  HPB_MALFORMED, HPB_IDENTITY_MISMATCH, HPB_MISSING_PREREQUISITE,
  HPB_EXPIRED, HPB_REPLAY, HPB_LOSS_OF_CONTROL, HPB_HANDOFF_FAILURE,
  HPB_CRASHED, HPB_NONE_MODEL_MATCH
};
typedef struct {
  unsigned char phase, spent;
  unsigned char first[HPB_INPUT_SIZE];
  uint64_t last_now;
} hpb_model_state;

/* Expected identities are source constants, never supplied by the caller.
 * Matching these untrusted observations does NOT authenticate any real bytes.
 */
static const char hpb_pins[6][65] = {
  "11c150b3ce7561e86fe78c34e66e8bf94c361491e50b923acbda97b11dd0820f",
  "e1e42e0d186b3794b336f8133455d8297618a9b887d8244a31c6f19aa80815c7",
  "c513b31efbf6c0ac6f9cc3f8b73f3731f67d104551fece69b68ff760356f2db4",
  "e2b8441453a0eb9ca1987a2bd297fb583ff6357e51391595f212f06b7a9cb858",
  "248c04c5f4c31379b5d8afd9a86c43f80d975d1c4f7da95ceafa6fdf4da43f42",
  "59a6895495e2de203378d63b25d847a1654112bcbbde47334b96c9f20bc0a4b6"
};

/* Callers use initialized, private, valid, nonoverlapping ordinary C storage.
 * This API is not a hostile-process pointer or mutable-state trust boundary.
 */
static void hpb_model_init(hpb_model_state *state) {
  if (state != NULL) memset(state, 0, sizeof(*state));
}

/* These helpers see only already length-checked fixed-offset fields. */
static uint64_t hpb_get(const unsigned char *p, size_t n) {
  uint64_t value = 0;
  for (size_t i = 0; i < n; i++) value = (value << 8) | p[i];
  return value;
}
static void hpb_put(unsigned char *p, uint64_t value, size_t n) {
  for (size_t i = 0; i < n; i++) {
    p[n - i - 1U] = (unsigned char)(value & UINT64_C(255));
    value >>= 8;
  }
}
static unsigned hpb_nibble(char c) {
  return c >= 'a' ? (unsigned)(c - 'a') + 10U : (unsigned)(c - '0');
}
static int hpb_pin_equal(const unsigned char *bytes, const char *hex) {
  for (size_t i = 0; i < 32U; i++) {
    unsigned expected = 16U * hpb_nibble(hex[2U * i])
      + hpb_nibble(hex[2U * i + 1U]);
    if (bytes[i] != expected) return 0;
  }
  return 1;
}
static int hpb_nonzero(const unsigned char *p) {
  for (size_t i = 0; i < 32U; i++) if (p[i] != 0) return 1;
  return 0;
}
static int hpb_frame_valid(const unsigned char *p, size_t n) {
  /* Short-circuit length check precedes every input dereference. */
  return n == HPB_INPUT_SIZE && memcmp(p, "HPB1", 4U) == 0
    && hpb_get(p + 4U, 2U) == 1U
    && hpb_get(p + 6U, 2U) == HPB_INPUT_SIZE
    && hpb_nonzero(p + 8U)
    && p[372] <= HPB_SPENT_MODEL && p[373] <= HPB_CRASH
    && p[374] == 1U && p[375] == 0U
    && (hpb_get(p + 376U, 4U) & ~UINT64_C(0x1f)) == 0U
    && (hpb_get(p + 380U, 4U) & ~UINT64_C(0x3)) == 0U;
}
static int hpb_policy_matches(const unsigned char *p) {
  for (size_t i = 0; i < 6U; i++) {
    if (!hpb_pin_equal(p + 40U + 32U * i, hpb_pins[i])) return 0;
  }
  return hpb_get(p + 352U, 4U) == 10001U
    && hpb_get(p + 356U, 4U) == 10001U
    && hpb_get(p + 360U, 4U) == 0U
    && hpb_get(p + 364U, 4U) == 0U
    && hpb_get(p + 368U, 4U) == 0755U
    && hpb_get(p + 380U, 4U) == 3U;
}

/* 0: complete MODEL_ONLY reply, NEVER admission. -1: storage/API error;
 * state/output untouched. No partial reply, including on malformed frames.
 */
static int hpb_model_step(hpb_model_state *state, const unsigned char *input,
                          size_t input_length, unsigned char *output,
                          size_t output_capacity) {
  unsigned char reply[HPB_OUTPUT_SIZE] = {0};
  unsigned result = HPB_REFUSED, reason = HPB_MALFORMED;
  int canonical;
  if (state == NULL || output == NULL || output_capacity < HPB_OUTPUT_SIZE
      || (input == NULL && input_length != 0U)) return -1;

  canonical = hpb_frame_valid(input, input_length);
  /* An invalid schema/state never causes references to be echoed. */
  if (!canonical || state->phase > HPB_SPENT_MODEL || state->spent > 1U
      || ((state->phase >= HPB_REFUSED_MODEL) != (state->spent == 1U))
      || input[372] != state->phase) {
    canonical = 0;
    state->phase = HPB_REFUSED_MODEL;
    state->spent = 1U;
  } else if (state->spent) {
    reason = HPB_REPLAY;
    state->phase = HPB_SPENT_MODEL;
  } else if (state->phase != HPB_EMPTY
      && (memcmp(input + 8U, state->first + 8U, 336U) != 0
          || memcmp(input + 352U, state->first + 352U, 20U) != 0)) {
    /* Attempt, all pins/refs and epoch are immutable after first match. */
    reason = HPB_REPLAY;
    state->phase = HPB_REFUSED_MODEL;
    state->spent = 1U;
  } else if (!hpb_policy_matches(input)) {
    reason = HPB_IDENTITY_MISMATCH;
    state->phase = HPB_REFUSED_MODEL;
    state->spent = 1U;
  } else {
    unsigned event = input[373];
    uint64_t started = hpb_get(input + 328U, 8U);
    uint64_t deadline = hpb_get(input + 336U, 8U);
    uint64_t now = hpb_get(input + 344U, 8U);
    /* Valid loss events conservatively dominate simulated time invalidity. */
    if (event == HPB_HANDLE_LOST || event == HPB_STABILITY_LOST
        || event == HPB_SUPERVISOR_LOST || event == HPB_HANDOFF_FAILED
        || event == HPB_CRASH) {
      result = HPB_UNKNOWN;
      reason = event == HPB_CRASH ? HPB_CRASHED
        : event == HPB_HANDOFF_FAILED ? HPB_HANDOFF_FAILURE : HPB_LOSS_OF_CONTROL;
      state->phase = HPB_UNKNOWN_MODEL;
      state->spent = 1U;
    } else if (event == HPB_DEADLINE_ELAPSED || started > now
        || now >= deadline || (state->phase != HPB_EMPTY && now < state->last_now)) {
      reason = HPB_EXPIRED;
      state->phase = HPB_REFUSED_MODEL;
      state->spent = 1U;
    } else if (event == HPB_REQUIRE_START) {
      reason = HPB_MISSING_PREREQUISITE;
      state->phase = HPB_REFUSED_MODEL;
      state->spent = 1U;
    } else if (state->phase != HPB_EMPTY) {
      /* A second OBSERVE is a replay, not a rescan or automatic retry. */
      reason = HPB_REPLAY;
      state->phase = HPB_REFUSED_MODEL;
      state->spent = 1U;
    } else {
      memcpy(state->first, input, HPB_INPUT_SIZE);
      state->last_now = now;
      state->phase = HPB_IDENTITIES_MATCH_MODEL;
      result = HPB_MATCH;
      reason = HPB_NONE_MODEL_MATCH;
    }
  }

  memcpy(reply, "HPBO", 4U);
  hpb_put(reply + 4U, 1U, 2U);
  hpb_put(reply + 6U, HPB_OUTPUT_SIZE, 2U);
  reply[8] = (unsigned char)result;
  reply[9] = (unsigned char)reason;
  reply[10] = 1U; /* MODEL_ONLY_NOT_AUTHENTICATED, on EVERY response. */
  reply[11] = 0U; /* startPermitted is ALWAYS false. */
  if (canonical) {
    memcpy(reply + 12U, input + 8U, 32U);
    memcpy(reply + 44U, input + 232U, 96U);
    memcpy(reply + 140U, input + 336U, 8U);
  }
  hpb_put(reply + 148U, HPB_MISSING, 4U);
  memcpy(output, reply, HPB_OUTPUT_SIZE);
  return 0;
}
