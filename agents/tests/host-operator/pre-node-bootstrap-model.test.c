/* Authored synthetic vectors: WRITTEN_NOT_EXECUTED / RUNTIME_UNVERIFIED.
 * Deliberately no main, build registration, runner or effectful provider.
 * This artifact cannot establish real bootstrap, kernel or deployment trust.
 */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "../../host-operator-auth/native/pre-node-bootstrap-model.c"

/* Independent fixture literals, compared statically with the merged contract.
 * Do not construct observed identities from the model's expected-pin table.
 */
static const char vector_pins[6][65] = {
  "11c150b3ce7561e86fe78c34e66e8bf94c361491e50b923acbda97b11dd0820f",
  "e1e42e0d186b3794b336f8133455d8297618a9b887d8244a31c6f19aa80815c7",
  "c513b31efbf6c0ac6f9cc3f8b73f3731f67d104551fece69b68ff760356f2db4",
  "e2b8441453a0eb9ca1987a2bd297fb583ff6357e51391595f212f06b7a9cb858",
  "248c04c5f4c31379b5d8afd9a86c43f80d975d1c4f7da95ceafa6fdf4da43f42",
  "59a6895495e2de203378d63b25d847a1654112bcbbde47334b96c9f20bc0a4b6"
};
static void vector_u64(unsigned char *p, uint64_t n) {
  for (unsigned i = 0; i < 8U; i++) p[i] = (unsigned char)(n >> (56U - 8U * i));
}
static void vector_frame(unsigned char p[384]) {
  static const char hex[] = "0123456789abcdef";
  memset(p, 0, 384U);
  memcpy(p, "HPB1", 4U);
  p[5] = 1; p[6] = 1; p[7] = 128; p[8] = 0x11;
  for (size_t i = 0; i < 6U; i++) {
    for (size_t j = 0; j < 32U; j++) {
      const char *a = strchr(hex, vector_pins[i][2U * j]);
      const char *b = strchr(hex, vector_pins[i][2U * j + 1U]);
      assert(a != NULL && b != NULL);
      p[40U + 32U * i + j] = (unsigned char)(16 * (a - hex) + (b - hex));
    }
  }
  vector_u64(p + 328, 100);
  vector_u64(p + 336, 1000);
  vector_u64(p + 344, 200);
  p[354] = 0x27; p[355] = 0x11; /* 10001 */
  p[358] = 0x27; p[359] = 0x11;
  p[370] = 1; p[371] = 0xed; /* 0755 */
  p[374] = 1; p[379] = 31; p[383] = 3;
}
static void vector_invariants(const unsigned char out[152]) {
  assert(memcmp(out, "HPBO\0\1\0\230", 8U) == 0);
  assert(out[8] <= 2 && out[9] <= 8);
  assert(out[10] == 1 && out[11] == 0);
  assert(out[148] == 0 && out[149] == 0 && out[150] == 0 && out[151] == 31);
}
static void vector_expect(hpb_model_state *s, const unsigned char *in, size_t n,
                          unsigned result, unsigned reason, unsigned phase) {
  unsigned char out[160];
  memset(out, 0xa5, sizeof(out));
  assert(hpb_model_step(s, in, n, out, sizeof(out)) == 0);
  vector_invariants(out);
  assert(out[8] == result && out[9] == reason && s->phase == phase);
  assert(s->spent == (phase >= 2U));
  for (size_t i = 152; i < sizeof(out); i++) assert(out[i] == 0xa5);
  if (reason == 0) {
    for (size_t i = 12; i < 148U; i++) assert(out[i] == 0);
  }
}
static void vector_fresh(const unsigned char *in, size_t n, unsigned reason) {
  hpb_model_state s;
  hpb_model_init(&s);
  vector_expect(&s, in, n, 1, reason, 2);
}
static void vector_matched(hpb_model_state *s, unsigned char in[384]) {
  hpb_model_init(s);
  vector_frame(in);
  vector_expect(s, in, 384, 0, 8, 1);
  in[372] = 1;
}

/* No runner calls this function. Review the complete artifact statically. */
static void hpb_model_vectors(void) {
  unsigned char in[424], changed[424], out[160], before_out[160];
  hpb_model_state s, before;
  static const unsigned char golden[152] = {
    [0] = 'H', [1] = 'P', [2] = 'B', [3] = 'O', [5] = 1, [7] = 152,
    [9] = 8, [10] = 1, [12] = 0x11, [146] = 3, [147] = 232, [151] = 31
  };
  vector_frame(in);
  hpb_model_init(&s);
  assert(hpb_model_step(&s, in, 384, out, sizeof(out)) == 0);
  assert(memcmp(out, golden, sizeof(golden)) == 0);
  assert(s.last_now == 200 && memcmp(s.first, in, 384) == 0);

  /* Every truncation, both formerly ambiguous lengths and trailing bytes. */
  for (size_t n = 0; n < 384; n++) vector_fresh(in, n, 0);
  memset(in + 384, 0, 40);
  vector_fresh(in, 385, 0); vector_fresh(in, 424, 0);
  vector_fresh(NULL, 0, 0);
  for (size_t i = 0; i < 8; i++) {
    memcpy(changed, in, sizeof(in)); changed[i] ^= 1;
    vector_fresh(changed, 384, 0);
  }
  for (unsigned value = 0; value < 256; value++) {
    vector_frame(in); in[374] = (unsigned char)value;
    if (value != 1) vector_fresh(in, 384, 0);
    vector_frame(in); in[375] = (unsigned char)value;
    if (value != 0) vector_fresh(in, 384, 0);
    vector_frame(in); in[372] = (unsigned char)value;
    if (value != 0) vector_fresh(in, 384, 0);
    vector_frame(in); in[373] = (unsigned char)value;
    if (value > 7) vector_fresh(in, 384, 0);
  }
  for (unsigned bit = 5; bit < 32; bit++) {
    vector_frame(in); in[379U - bit / 8U] |= (unsigned char)(1U << (bit % 8U));
    vector_fresh(in, 384, 0);
  }
  for (unsigned bit = 2; bit < 32; bit++) {
    vector_frame(in); in[383U - bit / 8U] |= (unsigned char)(1U << (bit % 8U));
    vector_fresh(in, 384, 0);
  }
  vector_frame(in); memset(in + 8, 0, 32); vector_fresh(in, 384, 0);
  for (size_t i = 40; i < 232; i++) {
    vector_frame(in); in[i] ^= 1; vector_fresh(in, 384, 1);
  }
  for (size_t i = 352; i < 372; i++) {
    vector_frame(in); in[i] ^= 1; vector_fresh(in, 384, 1);
  }
  for (unsigned mask = 0; mask < 3; mask++) {
    vector_frame(in); in[383] = (unsigned char)mask; vector_fresh(in, 384, 1);
  }

  /* Missing/forged references and falsely cleared prerequisites never admit. */
  for (unsigned mask = 0; mask < 32; mask++) {
    for (unsigned forged = 0; forged < 2; forged++) {
      vector_frame(in); in[379] = (unsigned char)mask;
      memset(in + 232, forged ? 0xff : 0, 96);
      hpb_model_init(&s);
      vector_expect(&s, in, 384, 0, 8, 1);
      in[372] = 1; in[373] = 1;
      vector_expect(&s, in, 384, 1, 2, 2);
    }
  }
  /* Every event from EMPTY and MATCH, with explicit independent outcomes. */
  for (unsigned phase = 0; phase < 2; phase++) {
    for (unsigned event = 0; event < 8; event++) {
      vector_frame(in); hpb_model_init(&s);
      if (phase == 1) vector_matched(&s, in);
      in[373] = (unsigned char)event;
      if (event == 0) vector_expect(&s, in, 384, phase ? 1 : 0, phase ? 4 : 8, phase ? 2 : 1);
      else if (event == 1) vector_expect(&s, in, 384, 1, 2, 2);
      else if (event == 4) vector_expect(&s, in, 384, 1, 3, 2);
      else vector_expect(&s, in, 384, 2, event == 7 ? 7 : event == 6 ? 6 : 5, 3);
      if (s.spent) {
        in[372] = s.phase;
        vector_expect(&s, in, 384, 1, 4, 4);
        in[372] = 4;
        for (unsigned later = 0; later < 8; later++) {
          in[373] = (unsigned char)later;
          vector_expect(&s, in, 384, 1, 4, 4);
        }
      }
    }
  }
  /* All immutable context bytes, including evidence/epoch, resist replacement. */
  for (size_t i = 8; i < 344; i++) {
    vector_matched(&s, in); in[i] ^= 1; in[373] = 1;
    /* attempt remains nonzero: its initial first byte is 0x11, not 1. */
    vector_expect(&s, in, 384, 1, 4, 2);
  }
  for (size_t i = 352; i < 372; i++) {
    vector_matched(&s, in); in[i] ^= 1; in[373] = 1;
    vector_expect(&s, in, 384, 1, 4, 2);
  }
  /* Each of the three terminal phases rejects each event, without revival. */
  for (unsigned terminal = 2; terminal <= 4; terminal++) {
    for (unsigned event = 0; event < 8; event++) {
      vector_matched(&s, in);
      in[373] = terminal == 3 ? 7 : 1;
      vector_expect(&s, in, 384, terminal == 3 ? 2 : 1,
                    terminal == 3 ? 7 : 2, terminal == 3 ? 3 : 2);
      if (terminal == 4) {
        in[372] = 2;
        vector_expect(&s, in, 384, 1, 4, 4);
      }
      in[372] = (unsigned char)terminal; in[373] = (unsigned char)event;
      vector_expect(&s, in, 384, 1, 4, 4);
    }
  }
  vector_matched(&s, in); in[372] = 0; vector_expect(&s, in, 384, 1, 0, 2);
  vector_matched(&s, in); s.phase = 255; vector_expect(&s, in, 384, 1, 0, 2);
  vector_matched(&s, in); s.spent = 1; vector_expect(&s, in, 384, 1, 0, 2);
  vector_matched(&s, in); s.spent = 2; vector_expect(&s, in, 384, 1, 0, 2);

  /* Simulated time boundaries; no wall/monotonic clock is ever accessed. */
  vector_frame(in); vector_u64(in + 344, 99); vector_fresh(in, 384, 3);
  vector_frame(in); vector_u64(in + 344, 1000); vector_fresh(in, 384, 3);
  vector_frame(in); vector_u64(in + 336, 0); vector_fresh(in, 384, 3);
  vector_frame(in); vector_u64(in + 328, UINT64_MAX); vector_fresh(in, 384, 3);
  vector_frame(in); vector_u64(in + 344, UINT64_MAX); vector_fresh(in, 384, 3);
  vector_frame(in); vector_u64(in + 336, UINT64_MAX);
  vector_u64(in + 344, UINT64_MAX - 1U); hpb_model_init(&s);
  vector_expect(&s, in, 384, 0, 8, 1); /* no addition/wraparound */
  vector_matched(&s, in); vector_u64(in + 344, 199); in[373] = 1;
  vector_expect(&s, in, 384, 1, 3, 2);
  vector_matched(&s, in); vector_u64(in + 344, 1000); in[373] = 7;
  vector_expect(&s, in, 384, 2, 7, 3); /* loss dominates modeled expiry */

  /* Valid echoes are untrusted labels; complete malformed replies zero them. */
  vector_frame(in); memset(in + 232, 0x6a, 96); hpb_model_init(&s);
  assert(hpb_model_step(&s, in, 384, out, sizeof(out)) == 0);
  vector_invariants(out); assert(memcmp(out + 44, in + 232, 96) == 0);
  in[372] = 1; in[375] = 1;
  vector_expect(&s, in, 384, 1, 0, 2);

  /* API errors do not consume state or publish even a partial response. */
  vector_frame(in); hpb_model_init(&s);
  memcpy(&before, &s, sizeof(s)); memset(out, 0xa5, sizeof(out));
  memcpy(before_out, out, sizeof(out));
  for (size_t capacity = 0; capacity < 152; capacity++) {
    assert(hpb_model_step(&s, in, 384, out, capacity) == -1);
    assert(memcmp(&s, &before, sizeof(s)) == 0);
    assert(memcmp(out, before_out, sizeof(out)) == 0);
  }
  assert(hpb_model_step(NULL, in, 384, out, sizeof(out)) == -1);
  assert(hpb_model_step(&s, in, 384, NULL, 152) == -1);
  assert(hpb_model_step(&s, NULL, 384, out, sizeof(out)) == -1);
  assert(memcmp(&s, &before, sizeof(s)) == 0);
  assert(memcmp(out, before_out, sizeof(out)) == 0);
}
