#ifndef AGE77_OBSERVER_H
#define AGE77_OBSERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* These are synthetic policy limits, not host enforcement. */
#define OBSERVER_MEMORY_BYTES UINT64_C(67108864)
#define OBSERVER_ACTIVE_MS UINT64_C(10000)
#define OBSERVER_REAP_MS UINT64_C(11000)
#define OBSERVER_MAX_TASKS 16U
#define OBSERVER_MAX_RECORDS 4096U
#define OBSERVER_MAX_TRACE_BYTES 262144U
#define OBSERVER_MAX_PATH_BYTES 4096U

/* A first uncertainty is immutable. This is not an execution adapter. */
typedef struct {
    bool unknown;
    const char *first_reason;
    uint32_t first_ordinal;
} observer_result;

void observer_mark_unknown(observer_result *result, const char *reason,
                           uint32_t ordinal);


/* Bounded lexical intake; v3 schema validation is a separate call. */
#define OBSERVER_INPUT_CAP 524288U
#define OBSERVER_JSON_MAX_DEPTH 32U
#define OBSERVER_JSON_MAX_TOKENS 200000U

typedef struct {
    unsigned char bytes[OBSERVER_INPUT_CAP];
    size_t length;
    bool failed;
} observer_json_input;

void observer_json_init(observer_json_input *input);
bool observer_json_feed(observer_json_input *input, const unsigned char *bytes,
                        size_t length);
bool observer_json_finish(observer_json_input *input);

/* Structural v3 intake; transition semantics are not established by this API. */
bool observer_v3_validate(observer_json_input *input, size_t *case_count);

#define OBSERVER_MAX_FACTS 64U
#define OBSERVER_BINDINGS 9U
#define OBSERVER_TEXT_CAP 129U

typedef enum { OBS_VALUE_NULL, OBS_VALUE_BOOL, OBS_VALUE_INTEGER, OBS_VALUE_TEXT } observer_value_kind;
typedef struct {
    observer_value_kind kind;
    bool boolean;
    uint64_t integer;
    char text[OBSERVER_TEXT_CAP];
    char unavailable_reason[OBSERVER_TEXT_CAP];
} observer_scalar;
typedef struct { char name[OBSERVER_TEXT_CAP]; observer_scalar value; } observer_named_fact;
typedef struct {
    uint32_t ordinal;
    char transition[OBSERVER_TEXT_CAP];
    char event[OBSERVER_TEXT_CAP];
    char task[OBSERVER_TEXT_CAP];
    observer_named_fact facts[OBSERVER_MAX_FACTS];
    size_t fact_count;
    observer_scalar bindings[OBSERVER_BINDINGS];
    bool has_limit_attempt;
    char limit_kind[OBSERVER_TEXT_CAP];
    uint64_t prior_value, attempted_value;
    uint64_t baseline_tasks, baseline_records, baseline_trace_bytes;
    bool guard_before_reservation, reservation_performed, commit_performed;
    char candidate_task[OBSERVER_TEXT_CAP];
    /* Optional typed synthetic extension, never inferred from an oracle. */
    bool syscall_result_present, syscall_failed;
    bool record_size_present;
    uint64_t record_encoded_bytes, record_framing_bytes;
} observer_observation;

/* All reads require successful validation; validated bytes are snapshotted.
 * The decoder uses fixed static storage and is intentionally non-reentrant.
 * Observation reads never expose expected outcomes or proposed actions. */
bool observer_v3_read_observation(size_t case_number, size_t observation_index,
                                  observer_observation *out);

#define OBSERVER_MAX_ASSUMPTIONS 12U
typedef struct {
    char registered_tasks[OBSERVER_MAX_TASKS][OBSERVER_TEXT_CAP];
    size_t registered_count;
    char assumptions[OBSERVER_MAX_ASSUMPTIONS][OBSERVER_TEXT_CAP];
    size_t assumption_count;
    observer_scalar pending_entry, pending_pair, purported_exec_entry, exec_sibling;
    bool has_purported_exec_pending, purported_exec_pending;
    bool has_sibling_group, sibling_same_thread_group;
    bool has_stopped_registry, registry_members_stopped;
    bool has_pending_conditions;
    bool siblings_stopped, path_held, dirfd_held, nofollow_chain_held;
    bool custody_held, root_cwd_namespace_bound;
} observer_initial_state;

bool observer_v3_read_initial(size_t case_number, observer_initial_state *out);

typedef struct {
    observer_result result;
    bool registered[OBSERVER_MAX_TASKS];
    bool exiting[OBSERVER_MAX_TASKS];
    char exit_pair[OBSERVER_MAX_TASKS][OBSERVER_TEXT_CAP];
    unsigned registered_count;
    bool pending_exec;
    bool awaiting_initial_exec_entry;
    bool pending_relevant;
    bool pending_nonrelevant;
    bool fragment_finished;
    uint32_t last_ordinal;
    bool has_elapsed;
    uint64_t last_elapsed_ms;
    bool has_record_count, has_trace_count;
    uint64_t last_record_count, last_trace_count;
    bool record_accounting_started;
    uint64_t accounted_records, accounted_trace_bytes;
    char pending_task[OBSERVER_TEXT_CAP];
    char pending_pair[OBSERVER_TEXT_CAP];
    char exec_task[OBSERVER_TEXT_CAP];
    char initial_exec_task[OBSERVER_TEXT_CAP];
    char explicit_exec_sibling[OBSERVER_TEXT_CAP];
} observer_state;

typedef struct {
    const char *action;
    const char *next_stop;
    uint16_t synthetic_target_mask; /* Never a real identity or operation. */
} observer_decision;

bool observer_state_init(observer_state *state, const observer_initial_state *initial);
bool observer_step(observer_state *state, const observer_observation *observation,
                   observer_decision *decision);
/* Finalize once: an outstanding named stop at EOF becomes UNKNOWN. */
bool observer_finish_fragment(observer_state *state);

/* Comparison-only oracle accessors; never pass these into observer_step. */
typedef struct { char classification[OBSERVER_TEXT_CAP]; char reason[OBSERVER_TEXT_CAP]; bool has_ordinal; uint32_t ordinal; } observer_oracle;
bool observer_v3_case_length(size_t case_number, size_t *length);
bool observer_v3_read_oracle(size_t case_number, observer_oracle *out);
bool observer_v3_read_expected_decision(size_t case_number, size_t observation_index,
                                        char action[OBSERVER_TEXT_CAP], char next[OBSERVER_TEXT_CAP]);

/* Reserve before committing; failure leaves the output untouched. */
bool observer_checked_reserve(uint64_t current, uint64_t delta, uint64_t limit, uint64_t *next);

/* Exact serialized bytes, including framing, accumulate across all tasks.
 * This is synthetic accounting; it does not emit a record. */
typedef struct { uint64_t records, trace_bytes; } observer_record_totals;
bool observer_record_commit(observer_record_totals *totals, uint64_t encoded_bytes,
                            uint64_t framing_bytes);
/* Start a measured stream only with an explicit pre-commit baseline. */
bool observer_accounting_begin(observer_state *state, uint64_t records, uint64_t trace_bytes);

/* Complete UTF-8 path, measured in bytes; NUL and truncation are rejected. */
bool observer_path_valid(const unsigned char *bytes, size_t length, bool allow_explicit_empty);

#endif
