#include "observer.h"

#include <stdio.h>
#include <string.h>

static observer_json_input input;
static unsigned char fixture_copy[OBSERVER_INPUT_CAP];
static unsigned failures;

static void expect(bool condition, const char *name)
{
    if (!condition) {
        (void)fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static bool scan(const unsigned char *data, size_t length)
{
    observer_json_init(&input);
    return observer_json_feed(&input, data, length) && observer_json_finish(&input);
}

/* Replay input observations only; never consult the fixture oracle. */
static bool replay_prefix(size_t case_number, size_t count, observer_state *state)
{
    observer_initial_state initial;
    observer_observation observation;
    observer_decision decision;
    if (!observer_v3_read_initial(case_number,&initial) || !observer_state_init(state,&initial)) return false;
    for (size_t i=0U;i<count;i++)
        if (!observer_v3_read_observation(case_number,i,&observation) ||
            !observer_step(state,&observation,&decision)) return false;
    return true;
}

static void check_limit(const char *name, uint64_t value, const char *reason, bool clock)
{
    observer_initial_state initial = {0};
    (void)strcpy(initial.assumptions[0], "NO_PRIOR_UNKNOWN");
    initial.assumption_count=1U;
    (void)strcpy(initial.registered_tasks[0], "TASK_A");
    (void)strcpy(initial.registered_tasks[1], "TASK_B");
    initial.registered_count=2U;
    if (strcmp(name,"tasks")==0) {
        for (size_t i=0U;i<OBSERVER_MAX_TASKS;i++) {
            (void)snprintf(initial.registered_tasks[i],OBSERVER_TEXT_CAP,"TASK_%c",(int)('A'+(int)i));
        }
        initial.registered_count=OBSERVER_MAX_TASKS;
    }
    observer_state state;
    observer_observation event = {0};
    observer_decision decision;
    event.ordinal=1U;
    (void)strcpy(event.transition,"T08");
    (void)strcpy(event.event,"EXEC_ENTRY");
    (void)strcpy(event.task,"TASK_A");
    (void)strcpy(event.facts[0].name,"leader");
    event.facts[0].value.kind=OBS_VALUE_BOOL;
    event.facts[0].value.boolean=true;
    (void)strcpy(event.facts[1].name,name);
    event.facts[1].value.kind=OBS_VALUE_INTEGER;
    event.facts[1].value.integer=value;
    event.fact_count=2U;
    if (clock) {
        (void)strcpy(event.facts[2].name,"same_start");
        event.facts[2].value.kind=OBS_VALUE_BOOL;
        event.facts[2].value.boolean=true;
        event.fact_count=3U;
    }
    expect(observer_state_init(&state,&initial) && observer_step(&state,&event,&decision) &&
           state.result.unknown && strcmp(state.result.first_reason,reason)==0, name);
}

int main(int argc, char **argv)
{
    static const unsigned char good[] = "{\"a\":[0,true,null,\"\\uD83D\\uDE00\"]}";
    static const unsigned char duplicate[] = "{\"a\":1,\"\\u0061\":2}";
    static const unsigned char truncated[] = "{\"a\":[1,2]";
    static const unsigned char bad_utf8[] = { '{', '"', 'a', '"', ':', '"', 0xc0U, 0x80U, '"', '}' };
    static const unsigned char bad_surrogate[] = "{\"a\":\"\\uD800\"}";
    static const unsigned char leading_zero[] = "{\"a\":01}";
    static const unsigned char trailing[] = "{}{}";
    static const unsigned char valid_utf8[] = { '"', 0xf0U, 0x9fU, 0x98U, 0x80U, '"' };
    expect(scan(good, sizeof(good)-1U), "well formed JSON");
    expect(!scan(duplicate, sizeof(duplicate)-1U), "decoded duplicate key");
    expect(!scan(truncated, sizeof(truncated)-1U), "truncated document");
    expect(!scan(bad_utf8, sizeof(bad_utf8)), "invalid UTF-8");
    expect(!scan(bad_surrogate, sizeof(bad_surrogate)-1U), "unpaired surrogate");
    expect(!scan(leading_zero, sizeof(leading_zero)-1U), "leading zero");
    expect(!scan(trailing, sizeof(trailing)-1U), "trailing document");
    observer_json_init(&input);
    expect(observer_json_feed(&input, valid_utf8, 3U) &&
           observer_json_feed(&input, valid_utf8+3U, sizeof(valid_utf8)-3U) &&
           observer_json_finish(&input), "split UTF-8");
    observer_json_init(&input);
    expect(!observer_json_feed(&input, good, OBSERVER_INPUT_CAP+1U), "input cap");
    observer_result outcome = { false, NULL, 0U };
    observer_mark_unknown(&outcome, "FIRST", 3U);
    observer_mark_unknown(&outcome, "SECOND", 7U);
    expect(outcome.unknown && outcome.first_ordinal == 3U && strcmp(outcome.first_reason, "FIRST") == 0,
           "first UNKNOWN is retained");
    observer_initial_state synthetic = {0};
    (void)strcpy(synthetic.assumptions[0], "NO_PRIOR_UNKNOWN");
    synthetic.assumption_count=1U;
    (void)strcpy(synthetic.registered_tasks[0], "TASK_A");
    (void)strcpy(synthetic.registered_tasks[1], "TASK_B");
    synthetic.registered_count = 2U;
    observer_state state;
    expect(observer_state_init(&state, &synthetic), "synthetic initial registry");
    observer_observation event = {0};
    event.ordinal = 1U;
    (void)strcpy(event.transition, "T08");
    (void)strcpy(event.event, "EXEC_ENTRY");
    (void)strcpy(event.task, "TASK_A");
    (void)strcpy(event.facts[0].name, "leader");
    event.facts[0].value.kind = OBS_VALUE_BOOL;
    event.facts[0].value.boolean = true;
    event.fact_count = 1U;
    observer_decision decision;
    expect(observer_step(&state, &event, &decision) && state.result.unknown &&
           strcmp(state.result.first_reason, "UNSUPPORTED_SIBLING_EXEC") == 0 &&
           strcmp(decision.action, "NO_RESUME") == 0, "sibling exec denied");
    event.ordinal = 2U;
    (void)strcpy(event.transition, "T13");
    expect(observer_step(&state, &event, &decision) &&
           strcmp(state.result.first_reason, "UNSUPPORTED_SIBLING_EXEC") == 0 &&
           state.result.first_ordinal == 1U, "terminal handling preserves first reason");
    observer_state unknown_base;
    event.ordinal=1U;
    (void)strcpy(event.transition,"T08");
    (void)strcpy(event.event,"EXEC_ENTRY");
    expect(observer_state_init(&unknown_base,&synthetic) && observer_step(&unknown_base,&event,&decision) &&
           unknown_base.result.unknown, "multi-task terminal setup");
    observer_observation drain = {0};
    drain.ordinal=2U;
    (void)strcpy(drain.transition,"T11");
    (void)strcpy(drain.event,"EXIT_EVENT");
    (void)strcpy(drain.task,"TASK_B");
    const char *const drain_names[]={"termination_only","exit_status_bound","signal_zero","siblings_stopped"};
    for (size_t i=0U;i<4U;i++) {
        (void)strcpy(drain.facts[i].name,drain_names[i]);
        drain.facts[i].value.kind=OBS_VALUE_BOOL;
        drain.facts[i].value.boolean=true;
    }
    drain.bindings[7].kind=OBS_VALUE_TEXT;
    (void)strcpy(drain.bindings[7].text,"PAIR_TERMINAL_B");
    for (size_t mode=0U;mode<3U;mode++) {
        state=unknown_base;
        drain.fact_count=mode==0U?3U:4U;
        drain.facts[3].value.boolean=mode==2U;
        expect(observer_step(&state,&drain,&decision) && state.result.unknown &&
               strcmp(state.result.first_reason,"UNSUPPORTED_SIBLING_EXEC")==0 &&
               strcmp(decision.action,mode==2U?"EXIT_DRAIN_ZERO":"NO_RESUME")==0 &&
               state.exiting[1]==(mode==2U) && state.registered_count==2U,
               "terminal drain requires stopped survivors");
    }
    observer_state exit_base=state;
    observer_observation death = {0};
    death.ordinal=3U;
    (void)strcpy(death.transition,"T12");
    (void)strcpy(death.event,"FINAL_DEATH");
    (void)strcpy(death.task,"TASK_B");
    (void)strcpy(death.facts[0].name,"death_matched");
    death.facts[0].value.kind=OBS_VALUE_BOOL; death.facts[0].value.boolean=true;
    (void)strcpy(death.facts[1].name,"siblings_stopped");
    death.facts[1].value.kind=OBS_VALUE_BOOL;
    death.bindings[7]=drain.bindings[7];
    for (size_t mode=0U;mode<3U;mode++) {
        state=exit_base;
        death.fact_count=mode==0U?1U:2U;
        death.facts[1].value.boolean=mode==2U;
        expect(observer_step(&state,&death,&decision) && state.result.unknown &&
               strcmp(state.result.first_reason,"UNSUPPORTED_SIBLING_EXEC")==0 &&
               strcmp(decision.action,mode==2U?"REMOVE_AFTER_DEATH":"NO_RESUME")==0 &&
               state.exiting[1]==(mode!=2U) &&
               state.registered_count==(mode==2U?1U:2U),
               "terminal removal requires stopped survivors");
    }
    expect(observer_finish_fragment(&state) && state.result.unknown &&
           strcmp(state.result.first_reason,"UNSUPPORTED_SIBLING_EXEC")==0 && state.result.first_ordinal==1U,
           "matched terminal death clears drain and retains first UNKNOWN at EOF");
    unsigned char path[OBSERVER_MAX_PATH_BYTES+1U];
    for (size_t i=0U;i<OBSERVER_MAX_PATH_BYTES;i+=4U) {
        path[i]=0xf0U; path[i+1U]=0x9fU; path[i+2U]=0x98U; path[i+3U]=0x80U;
    }
    path[OBSERVER_MAX_PATH_BYTES]='x';
    expect(observer_path_valid(path,OBSERVER_MAX_PATH_BYTES,false), "inclusive multibyte path");
    expect(!observer_path_valid(path,sizeof(path),false), "overlong multibyte path");
    expect(!observer_path_valid(path,OBSERVER_MAX_PATH_BYTES-1U,false), "truncated multibyte path");
    path[0]=0U;
    expect(!observer_path_valid(path,OBSERVER_MAX_PATH_BYTES,false), "embedded NUL path");
    observer_initial_state empty = {0};
    (void)strcpy(empty.assumptions[0],"NO_PRIOR_UNKNOWN"); empty.assumption_count=1U;
    observer_state empty_state;
    observer_observation admission = {0};
    admission.ordinal=1U;
    (void)strcpy(admission.transition,"T13");
    (void)strcpy(admission.event,"ADMISSION_REFUSED");
    (void)strcpy(admission.task,"NO_TASK_OBSERVED");
    expect(observer_state_init(&empty_state,&empty) && observer_step(&empty_state,&admission,&decision) &&
           empty_state.result.unknown && decision.synthetic_target_mask==0U &&
           strcmp(decision.action,"NO_RESUME")==0, "no invented target for admission refusal");
    uint64_t count_value=0U;
    expect(observer_checked_reserve(0U,2048U,OBSERVER_MAX_RECORDS,&count_value) &&
           observer_checked_reserve(count_value,2048U,OBSERVER_MAX_RECORDS,&count_value) &&
           count_value==OBSERVER_MAX_RECORDS, "cumulative inclusive record reserve");
    expect(!observer_checked_reserve(count_value,1U,OBSERVER_MAX_RECORDS,&count_value) &&
           count_value==OBSERVER_MAX_RECORDS, "one-above reserve leaves count unchanged");
    expect(!observer_checked_reserve(UINT64_MAX-1U,2U,UINT64_MAX,&count_value), "overflow rejected");
    count_value=0U;
    expect(observer_checked_reserve(0U,131072U,OBSERVER_MAX_TRACE_BYTES,&count_value) &&
           observer_checked_reserve(count_value,131072U,OBSERVER_MAX_TRACE_BYTES,&count_value) &&
           count_value==OBSERVER_MAX_TRACE_BYTES, "cumulative inclusive trace reserve");
    expect(!observer_checked_reserve(count_value,1U,OBSERVER_MAX_TRACE_BYTES,&count_value),
           "one-above cumulative trace");
    observer_record_totals totals = { 0U, 0U };
    expect(observer_record_commit(&totals, 131071U, 1U) &&
           observer_record_commit(&totals, 131071U, 1U) &&
           totals.records == 2U && totals.trace_bytes == OBSERVER_MAX_TRACE_BYTES,
           "record bytes and framing accumulate across commits");
    expect(!observer_record_commit(&totals, 1U, 1U) && totals.records == 2U &&
           totals.trace_bytes == OBSERVER_MAX_TRACE_BYTES, "trace failure is atomic");
    totals.records = OBSERVER_MAX_RECORDS - 1U; totals.trace_bytes = 0U;
    expect(observer_record_commit(&totals, 1U, 1U) && totals.records == OBSERVER_MAX_RECORDS &&
           !observer_record_commit(&totals, 1U, 1U) && totals.trace_bytes == 2U,
           "record limit is inclusive and failure is atomic");
    expect(!observer_record_commit(&totals, UINT64_MAX, 1U) &&
           !observer_record_commit(&totals, 1U, 0U), "invalid framing fails closed");
    check_limit("memory_bytes", OBSERVER_MEMORY_BYTES, "UNSUPPORTED_SIBLING_EXEC", false);
    check_limit("memory_bytes", OBSERVER_MEMORY_BYTES+1U, "MEMORY_LIMIT", false);
    check_limit("tasks", OBSERVER_MAX_TASKS, "UNSUPPORTED_SIBLING_EXEC", false);
    check_limit("tasks", OBSERVER_MAX_TASKS+1U, "EVIDENCE_OR_TASK_LIMIT", false);
    check_limit("records", OBSERVER_MAX_RECORDS, "UNSUPPORTED_SIBLING_EXEC", false);
    check_limit("records", OBSERVER_MAX_RECORDS+1U, "EVIDENCE_OR_TASK_LIMIT", false);
    check_limit("serialized_trace_bytes", OBSERVER_MAX_TRACE_BYTES, "UNSUPPORTED_SIBLING_EXEC", false);
    check_limit("serialized_trace_bytes", OBSERVER_MAX_TRACE_BYTES+1U, "EVIDENCE_OR_TASK_LIMIT", false);
    check_limit("path_utf8_bytes", OBSERVER_MAX_PATH_BYTES, "UNSUPPORTED_SIBLING_EXEC", false);
    check_limit("path_utf8_bytes", OBSERVER_MAX_PATH_BYTES+1U, "EVIDENCE_OR_TASK_LIMIT", false);
    check_limit("active_elapsed_ms", OBSERVER_ACTIVE_MS-1U, "UNSUPPORTED_SIBLING_EXEC", true);
    check_limit("active_elapsed_ms", OBSERVER_ACTIVE_MS, "DEADLINE_EXPIRED", true);
    check_limit("active_elapsed_ms", OBSERVER_ACTIVE_MS+1U, "DEADLINE_EXPIRED", true);
    check_limit("reap_elapsed_ms", OBSERVER_REAP_MS-1U, "UNSUPPORTED_SIBLING_EXEC", true);
    check_limit("reap_elapsed_ms", OBSERVER_REAP_MS, "DEADLINE_EXPIRED", true);
    check_limit("reap_elapsed_ms", OBSERVER_REAP_MS+1U, "DEADLINE_EXPIRED", true);
    observer_observation clock_event = {0};
    clock_event.ordinal=1U;
    (void)strcpy(clock_event.transition,"T08");
    (void)strcpy(clock_event.event,"EXEC_ENTRY");
    (void)strcpy(clock_event.task,"TASK_A");
    (void)strcpy(clock_event.facts[0].name,"active_elapsed_ms");
    clock_event.facts[0].value.kind=OBS_VALUE_INTEGER;
    clock_event.facts[0].value.integer=100U;
    clock_event.fact_count=1U;
    expect(observer_state_init(&state,&synthetic) && observer_step(&state,&clock_event,&decision) &&
           state.result.unknown && strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0, "missing common start");
    (void)strcpy(clock_event.facts[1].name,"same_start");
    clock_event.facts[1].value.kind=OBS_VALUE_BOOL; clock_event.facts[1].value.boolean=true;
    clock_event.fact_count=2U;
    expect(observer_state_init(&state,&synthetic), "clock regression setup");
    state.has_elapsed=true; state.last_elapsed_ms=101U;
    expect(observer_step(&state,&clock_event,&decision) && state.result.unknown &&
           strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0, "clock regression");
    if (argc != 2) {
        (void)fprintf(stderr, "fixture path required\n");
        return 2;
    }
    FILE *fixture = fopen(argv[1], "rb");
    if (fixture == NULL) {
        (void)fprintf(stderr, "cannot open fixture\n");
        return 2;
    }
    observer_json_init(&input);
    unsigned char buffer[4096];
    size_t length;
    while ((length = fread(buffer, 1U, sizeof(buffer), fixture)) != 0U) {
        if (!observer_json_feed(&input, buffer, length)) break;
    }
    bool read_ok = ferror(fixture) == 0;
    if (fclose(fixture) != 0) read_ok = false;
    size_t count = 0U;
    bool accepted = read_ok && observer_v3_validate(&input, &count);
    expect(accepted && count == 53U, "closed v3 fixture inventory");
    if (accepted) {
        observer_observation observation;
        observer_initial_state initial;
        const size_t missing_stops[]={1U,2U,4U,6U,8U};
        for (size_t k=0U;k<sizeof(missing_stops)/sizeof(missing_stops[0]);k++) {
            size_t prefix=missing_stops[k];
            expect(replay_prefix(48U,prefix,&state) && !state.result.unknown &&
                   observer_finish_fragment(&state) && state.result.unknown &&
                   strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0 &&
                   state.result.first_ordinal==(uint32_t)(prefix+1U),
                   "EOF rejects each outstanding named stop");
        }
        const size_t matched_stops[]={3U,5U,7U,9U};
        for (size_t k=0U;k<sizeof(matched_stops)/sizeof(matched_stops[0]);k++)
            expect(replay_prefix(48U,matched_stops[k],&state) &&
                   observer_finish_fragment(&state) && !state.result.unknown,
                   "matching stop completes its obligation");
        expect(replay_prefix(2U,4U,&state) && state.registered_count==2U && !state.exiting[2] &&
               observer_finish_fragment(&state) && !state.result.unknown,
               "matched death permits surviving registry boundary");
        expect(replay_prefix(18U,1U,&state) && state.registered_count==16U &&
               observer_finish_fragment(&state) && !state.result.unknown,
               "matched capture permits scheduler boundary");
        expect(replay_prefix(2U,3U,&state) && state.registered_count==3U &&
               observer_finish_fragment(&state) && state.result.unknown &&
               state.result.first_ordinal==4U && strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0,
               "EOF detects one draining task among survivors");
        expect(replay_prefix(48U,4U,&state) && observer_v3_read_observation(48U,7U,&observation),
               "undeclared unsupported T11 during capture setup");
        observation.ordinal=5U;
        expect(observer_step(&state,&observation,&decision) && state.pending_relevant && state.result.unknown &&
               observer_finish_fragment(&state) && state.result.first_ordinal==5U &&
               strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0,
               "unsupported T11 leaves capture pending and retains first UNKNOWN at EOF");
        expect(replay_prefix(2U,1U,&state) && !state.result.unknown && state.registered_count==2U,
               "T05 fixture is independently valid without capture");
        expect(replay_prefix(48U,4U,&state) && observer_v3_read_observation(2U,0U,&observation),
               "otherwise-valid T05 during capture setup");
        observation.ordinal=5U;
        expect(observer_step(&state,&observation,&decision) && state.pending_relevant && state.result.unknown &&
               strcmp(decision.action,"NO_RESUME")==0 && state.result.first_ordinal==5U &&
               strcmp(state.result.first_reason,"OBSERVATION_AMBIGUOUS")==0,
               "T05 during capture is rejected at the event");
        observer_state t05_unknown=state;
        expect(observer_finish_fragment(&state) && state.result.first_ordinal==5U &&
               strcmp(state.result.first_reason,"OBSERVATION_AMBIGUOUS")==0,
               "EOF retains the T05 first UNKNOWN");
        expect(observer_v3_read_observation(1U,6U,&observation), "later terminal observation setup");
        observation.ordinal=6U;
        expect(observer_step(&t05_unknown,&observation,&decision) && t05_unknown.result.unknown &&
               strcmp(decision.action,"REQUEST_KILL_REAP")==0 && t05_unknown.result.first_ordinal==5U &&
               strcmp(t05_unknown.result.first_reason,"OBSERVATION_AMBIGUOUS")==0 &&
               observer_finish_fragment(&t05_unknown) && t05_unknown.result.first_ordinal==5U &&
               strcmp(t05_unknown.result.first_reason,"OBSERVATION_AMBIGUOUS")==0,
               "later terminal observation and EOF retain the T05 first UNKNOWN");
        expect(replay_prefix(2U,3U,&state), "terminal EOF retention setup");
        observer_mark_unknown(&state.result,"FIRST",2U);
        expect(observer_finish_fragment(&state) && state.result.first_ordinal==2U &&
               strcmp(state.result.first_reason,"FIRST")==0 &&
               !observer_step(&state,&observation,&decision),
               "EOF retains original UNKNOWN and disallows later resume");
        observer_observation initial_stop, wrong_stop;
        expect(observer_v3_read_initial(1U,&initial) && observer_v3_read_observation(1U,0U,&initial_stop) &&
               observer_v3_read_observation(1U,3U,&wrong_stop), "initial stop sequence setup");
        expect(observer_state_init(&state,&initial) && observer_step(&state,&initial_stop,&decision) &&
               observer_finish_fragment(&state) && state.result.unknown &&
               strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0 && state.result.first_ordinal==2U,
               "EOF cannot satisfy T01 next stop");
        wrong_stop.ordinal=2U;
        expect(observer_state_init(&state,&initial) && observer_step(&state,&initial_stop,&decision) &&
               state.awaiting_initial_exec_entry && observer_step(&state,&wrong_stop,&decision) &&
               state.result.unknown && strcmp(decision.action,"NO_RESUME")==0,
               "T01 rejects a wrong next stop");
        (void)strcpy(wrong_stop.transition,"T07");
        (void)strcpy(wrong_stop.event,"MISSING_OBSERVATION");
        expect(observer_state_init(&state,&initial) && observer_step(&state,&initial_stop,&decision) &&
               observer_step(&state,&wrong_stop,&decision) && state.result.unknown &&
               strcmp(state.result.first_reason,"MISSING_EXEC_EVENT")==0,
               "T01 rejects a missing exec entry");
        expect(observer_state_init(&state,&initial) && observer_step(&state,&initial_stop,&decision) &&
               observer_v3_read_observation(1U,1U,&wrong_stop) && observer_step(&state,&wrong_stop,&decision) &&
               !state.result.unknown && !state.awaiting_initial_exec_entry && state.pending_exec,
               "T01 accepts the bound exec entry");
        expect(observer_v3_read_initial(1U,&initial) && observer_v3_read_observation(1U,5U,&observation),
               "T04 input setup");
        observation.ordinal=1U;
        expect(observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
               state.result.unknown && strcmp(decision.action,"NO_RESUME")==0,
               "T04 missing independent classification fails closed");
        size_t fact_index=observation.fact_count;
        (void)strcpy(observation.facts[fact_index].name,"synthetic_operation_kind");
        observation.facts[fact_index].value.kind=OBS_VALUE_TEXT;
        (void)strcpy(observation.facts[fact_index].value.text,"SYNTHETIC_UNRECOGNIZED");
        (void)strcpy(observation.facts[fact_index+1U].name,"synthetic_nonrelevant_classification");
        observation.facts[fact_index+1U].value.kind=OBS_VALUE_TEXT;
        (void)strcpy(observation.facts[fact_index+1U].value.text,"FICTIONAL_NONRELEVANT");
        (void)strcpy(observation.facts[fact_index+2U].name,"namespace_stable");
        observation.facts[fact_index+2U].value.kind=OBS_VALUE_BOOL;
        observation.facts[fact_index+2U].value.boolean=false;
        observation.fact_count+=3U;
        expect(observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
               state.result.unknown && strcmp(decision.action,"NO_RESUME")==0,
               "T04 namespace mutation fails closed");
        observation.facts[fact_index+2U].value.boolean=true;
        expect(observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
               state.result.unknown && strcmp(state.result.first_reason,"OBSERVATION_AMBIGUOUS")==0,
               "T04 unreviewed classification cannot create an allowlist");
        expect(observer_v3_read_observation(7U, 0U, &observation) &&
               strcmp(observation.transition, "T08") == 0 &&
               strcmp(observation.event, "EXEC_ENTRY") == 0, "C07 input read");
        expect(observer_v3_read_initial(21U, &initial) && initial.registered_count == 16U,
               "C21 initial registry");
        expect(observer_v3_read_observation(47U, 0U, &observation) && observation.has_limit_attempt &&
               observation.attempted_value == 4097U && !observation.commit_performed,
               "C47 guarded input read");
        const size_t v3_cases[]={1U,42U,48U,49U,50U,51U,52U,53U};
        const char *const v3_reasons[]={"OBSERVATION_MISSING","LINKAGE_UNAVAILABLE",NULL,
            "OBSERVATION_MISSING","OBSERVATION_MISSING","LINKAGE_MISMATCH","LINKAGE_MISMATCH","UNSUPPORTED_OBJECT_OR_NAMESPACE"};
        const uint32_t v3_ordinals[]={6U,1U,0U,6U,6U,7U,7U,6U};
        for (size_t k=0U;k<sizeof(v3_cases)/sizeof(v3_cases[0]);k++) {
            size_t case_length=0U;
            bool ok=observer_v3_read_initial(v3_cases[k],&initial) && observer_state_init(&state,&initial) &&
                    observer_v3_case_length(v3_cases[k],&case_length);
            for (size_t j=0U;ok && j<case_length;j++)
                ok=observer_v3_read_observation(v3_cases[k],j,&observation) && observer_step(&state,&observation,&decision);
            if (v3_reasons[k]==NULL) expect(ok && !state.result.unknown,"v3 explicit fictional positive");
            else expect(ok && state.result.unknown && state.result.first_ordinal==v3_ordinals[k] &&
                        strcmp(state.result.first_reason,v3_reasons[k])==0,"v3 first-violation input");
        }
        expect(!observer_v3_read_observation(54U, 0U, &observation), "unknown case rejected");
        input.bytes[0] ^= 1U;
        expect(observer_v3_read_observation(1U,3U,&observation) &&
               strcmp(observation.event,"RELEVANT_ENTRY")==0, "validated fixture uses immutable snapshot");
        input.bytes[0] ^= 1U;
        const char *const unsupported_kinds[] = {"OPENAT2", "MEMFD_CREATE"};
        for (size_t k=0U;k<sizeof(unsupported_kinds)/sizeof(unsupported_kinds[0]);k++) {
            expect(observer_v3_read_initial(1U,&initial) && observer_v3_read_observation(1U,3U,&observation),
                   "unsupported operation setup");
            observation.ordinal=1U;
            for (size_t i=0U;i<observation.fact_count;i++)
                if (strcmp(observation.facts[i].name,"observation_kind")==0)
                    (void)strcpy(observation.facts[i].value.text,unsupported_kinds[k]);
            expect(observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
                   state.result.unknown && strcmp(state.result.first_reason,"OBSERVATION_AMBIGUOUS")==0 &&
                   strcmp(decision.action,"NO_RESUME")==0, "unproved operation fails closed");
        }
        const char *const entry_requirements[] = {"siblings_stopped", "custody_held", "lookup_chain_held",
            "path_held", "dirfd_held", "nofollow_chain_held", "root_cwd_namespace_bound", "external_custody_proved"};
        for (size_t k=0U;k<sizeof(entry_requirements)/sizeof(entry_requirements[0]);k++) {
            expect(observer_v3_read_initial(1U,&initial) && observer_v3_read_observation(1U,3U,&observation),
                   "entry custody setup");
            observation.ordinal=1U;
            bool found=false;
            for (size_t i=0U;i<observation.fact_count;i++) {
                if (strcmp(observation.facts[i].name,entry_requirements[k])==0) {
                    observation.facts[i].value.boolean=false; found=true;
                }
            }
            expect(found && observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
                   state.result.unknown && strcmp(decision.action,"NO_RESUME")==0,
                   "each missing entry custody proof fails closed");
        }
        const char *const exit_requirements[] = {"siblings_stopped", "return_attributable", "result_fd_bound",
            "metadata_hash_bound", "chain_stable", "record_committed", "pre_post_chain_compared",
            "fd_metadata_before_after_bound", "record_capacity_reserved"};
        for (size_t k=0U;k<sizeof(exit_requirements)/sizeof(exit_requirements[0]);k++) {
            expect(observer_v3_read_initial(18U,&initial) && observer_v3_read_observation(18U,0U,&observation),
                   "exit binding setup");
            bool found=false;
            for (size_t i=0U;i<observation.fact_count;i++) {
                if (strcmp(observation.facts[i].name,exit_requirements[k])==0) {
                    observation.facts[i].value.boolean=false; found=true;
                }
            }
            expect(found && observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
                   state.result.unknown && strcmp(decision.action,"NO_RESUME")==0,
                   "each missing exit binding fails closed");
        }
        expect(observer_v3_read_initial(23U,&initial) && observer_state_init(&state,&initial) &&
               observer_v3_read_observation(23U,0U,&observation) && observer_step(&state,&observation,&decision) &&
               state.result.unknown && strcmp(state.result.first_reason,"OBSERVER_LOSS")==0 &&
               decision.synthetic_target_mask==1U && strcmp(decision.action,"REQUEST_KILL_REAP")==0,
               "observer loss requests only registered synthetic target");
        expect(observer_v3_read_observation(23U,1U,&observation), "terminal drain setup");
        for (size_t i=0U;i<observation.fact_count;i++)
            if (strcmp(observation.facts[i].name,"signal_zero")==0) observation.facts[i].value.boolean=false;
        expect(observer_step(&state,&observation,&decision) &&
               strcmp(state.result.first_reason,"OBSERVER_LOSS")==0 &&
               strcmp(decision.action,"NO_RESUME")==0 && state.registered_count==1U,
               "nonzero terminal signal cannot drain or erase first unknown");
        expect(observer_v3_read_initial(18U,&initial) && observer_state_init(&state,&initial) &&
               observer_v3_read_observation(18U,0U,&observation) &&
               observer_step(&state,&observation,&decision) && !state.result.unknown &&
               strcmp(decision.action,"HOLD_AND_BIND")==0, "C18 complete exit");
        observation.syscall_result_present=true; observation.syscall_failed=true;
        for (size_t i=0U;i<observation.fact_count;i++) {
            if (strcmp(observation.facts[i].name,"result_fd_bound")==0 ||
                strcmp(observation.facts[i].name,"metadata_hash_bound")==0 ||
                strcmp(observation.facts[i].name,"fd_metadata_before_after_bound")==0)
                observation.facts[i].value.boolean=false;
        }
        observation.record_size_present=true; observation.record_encoded_bytes=20U; observation.record_framing_bytes=1U;
        expect(observer_state_init(&state,&initial) && observer_accounting_begin(&state,4095U,262123U) &&
               observer_step(&state,&observation,&decision) &&
               !state.result.unknown && state.accounted_records==4096U && state.accounted_trace_bytes==262144U,
               "failed synthetic syscall commits without inventing a descriptor");
        expect(observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
               state.result.unknown && strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0,
               "measured stream requires an explicit baseline");
        expect(observer_state_init(&state,&initial) && observer_accounting_begin(&state,4095U,262122U) &&
               observer_step(&state,&observation,&decision) && state.result.unknown &&
               state.accounted_records==4095U && state.accounted_trace_bytes==262122U,
               "mismatched aggregate leaves precommit totals intact");
        expect(observer_state_init(&state,&initial) && observer_accounting_begin(&state,4096U,262123U) &&
               observer_step(&state,&observation,&decision) && state.result.unknown &&
               strcmp(state.result.first_reason,"EVIDENCE_OR_TASK_LIMIT")==0 && state.accounted_records==4096U,
               "record overflow is detected before commitment");
        for (size_t i=0U;i<observation.fact_count;i++) {
            if (strcmp(observation.facts[i].name,"result_fd_bound")==0)
                observation.facts[i].value.boolean=true;
        }
        expect(observer_state_init(&state,&initial) && observer_accounting_begin(&state,4095U,262123U) && observer_step(&state,&observation,&decision) &&
               state.result.unknown && state.accounted_records==4095U,
               "failed synthetic syscall rejects a claimed descriptor");
        expect(observer_v3_read_observation(18U,0U,&observation), "restore C18 observation");
        for (size_t i=0U;i<observation.fact_count;i++) {
            if (strcmp(observation.facts[i].name,"record_committed")==0)
                observation.facts[i].value.boolean=false;
        }
        expect(observer_state_init(&state,&initial) && observer_step(&state,&observation,&decision) &&
               state.result.unknown && strcmp(state.result.first_reason,"OBSERVATION_MISSING")==0,
               "C18 missing commit fails closed");
        const size_t guards[]={21U,45U,46U,47U};
        for (size_t i=0U;i<sizeof(guards)/sizeof(guards[0]);i++) {
            expect(observer_v3_read_initial(guards[i],&initial) && observer_state_init(&state,&initial) &&
                   observer_v3_read_observation(guards[i],0U,&observation) &&
                   observer_step(&state,&observation,&decision) && state.result.unknown &&
                   strcmp(state.result.first_reason,"EVIDENCE_OR_TASK_LIMIT")==0, "guarded limit input");
        }
    }
    if (accepted) {
        size_t fixture_length=input.length;
        memcpy(fixture_copy,input.bytes,fixture_length);
        static const char *const before[]={"\"schema_version\": 3", "\"repository\"", "\"case_id\": \"C02\""};
        static const char *const after[]={"\"schema_version\": 4", "\"unknownxxx\"", "\"case_id\": \"C01\""};
        static const char *const labels[]={"unknown version", "unknown field", "duplicate case id"};
        for (size_t mutation=0U;mutation<3U;mutation++) {
            size_t match_length=strlen(before[mutation]), position=0U;
            while (position+match_length<=fixture_length &&
                   memcmp(fixture_copy+position,before[mutation],match_length)!=0) position++;
            expect(position+match_length<=fixture_length && strlen(after[mutation])==match_length, labels[mutation]);
            if (position+match_length>fixture_length || strlen(after[mutation])!=match_length) continue;
            observer_json_init(&input);
            expect(observer_json_feed(&input,fixture_copy,fixture_length), labels[mutation]);
            memcpy(input.bytes+position,after[mutation],match_length);
            size_t ignored=0U;
            expect(!observer_v3_validate(&input,&ignored), labels[mutation]);
        }
        static const char c42_id[]="\"case_id\": \"C42\"";
        static const char observed[]="\"observations\"";
        static const char missing_transition[]="\"T13\"";
        size_t position=0U;
        while (position+sizeof(c42_id)-1U<=fixture_length &&
               memcmp(fixture_copy+position,c42_id,sizeof(c42_id)-1U)!=0) position++;
        size_t end=position;
        while (end+sizeof(observed)-1U<=fixture_length &&
               memcmp(fixture_copy+end,observed,sizeof(observed)-1U)!=0) end++;
        size_t target=position;
        while (target+sizeof(missing_transition)-1U<=end &&
               memcmp(fixture_copy+target,missing_transition,sizeof(missing_transition)-1U)!=0) target++;
        expect(target+sizeof(missing_transition)-1U<=end,"C42 metadata mutation target");
        if (target+sizeof(missing_transition)-1U<=end) {
            observer_json_init(&input);
            expect(observer_json_feed(&input,fixture_copy,fixture_length),"C42 metadata mutation feed");
            memcpy(input.bytes+target,"\"T12\"",sizeof(missing_transition)-1U);
            size_t ignored=0U;
            expect(!observer_v3_validate(&input,&ignored),"unlisted observation transition rejected");
        }
    }
    return failures == 0U ? 0 : 1;
}
