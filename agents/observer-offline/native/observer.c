#include "observer.h"

void observer_mark_unknown(observer_result *result, const char *reason,
                           uint32_t ordinal)
{
    if (result == NULL || result->unknown) {
        return;
    }
    result->unknown = true;
    result->first_reason = reason != NULL ? reason : "OBSERVATION_MISSING";
    result->first_ordinal = ordinal;
}

#include <string.h>

bool observer_checked_reserve(uint64_t current, uint64_t delta, uint64_t limit, uint64_t *next)
{
    if (next==NULL || current>limit || delta>limit-current) return false;
    *next=current+delta;
    return true;
}

bool observer_record_commit(observer_record_totals *totals, uint64_t encoded_bytes,
                            uint64_t framing_bytes)
{
    uint64_t record_count, framed_bytes, trace_bytes;
    if (totals == NULL || encoded_bytes == 0U || framing_bytes == 0U ||
        !observer_checked_reserve(totals->records, 1U, OBSERVER_MAX_RECORDS, &record_count) ||
        !observer_checked_reserve(encoded_bytes, framing_bytes, OBSERVER_MAX_TRACE_BYTES, &framed_bytes) ||
        !observer_checked_reserve(totals->trace_bytes, framed_bytes, OBSERVER_MAX_TRACE_BYTES, &trace_bytes))
        return false;
    totals->records = record_count;
    totals->trace_bytes = trace_bytes;
    return true;
}

bool observer_accounting_begin(observer_state *state, uint64_t records, uint64_t trace_bytes)
{
    if (state == NULL || state->result.unknown || state->record_accounting_started ||
        records > OBSERVER_MAX_RECORDS || trace_bytes > OBSERVER_MAX_TRACE_BYTES) return false;
    state->record_accounting_started = true;
    state->accounted_records = records;
    state->accounted_trace_bytes = trace_bytes;
    return true;
}

static int task_index(const char *task)
{
    if (task == NULL || strlen(task) != 6U || memcmp(task, "TASK_", 5U) != 0 ||
        task[5] < 'A' || task[5] > 'P') return -1;
    return (int)(task[5] - 'A');
}

static bool copy_token(char *dst, const char *src)
{
    size_t length = strlen(src);
    if (length >= OBSERVER_TEXT_CAP) return false;
    memcpy(dst, src, length + 1U);
    return true;
}

static bool has_assumption(const observer_initial_state *initial, const char *name)
{
    for (size_t i=0U;i<initial->assumption_count;i++)
        if (strcmp(initial->assumptions[i],name)==0) return true;
    return false;
}

bool observer_state_init(observer_state *state, const observer_initial_state *initial)
{
    if (state==NULL || initial==NULL || initial->registered_count>OBSERVER_MAX_TASKS ||
        !has_assumption(initial,"NO_PRIOR_UNKNOWN")) return false;
    memset(state,0,sizeof(*state));
    for (size_t i=0U;i<initial->registered_count;i++) {
        int task=task_index(initial->registered_tasks[i]);
        if (task<0 || state->registered[(size_t)task]) return false;
        state->registered[(size_t)task]=true;
        state->registered_count++;
    }
    if (initial->has_stopped_registry && !initial->registry_members_stopped) return false;
    if (initial->has_sibling_group || initial->exec_sibling.kind==OBS_VALUE_TEXT) {
        int sibling=initial->exec_sibling.kind==OBS_VALUE_TEXT ? task_index(initial->exec_sibling.text) : -1;
        if (!initial->has_sibling_group || !initial->sibling_same_thread_group || sibling<0 ||
            !state->registered[(size_t)sibling] || !copy_token(state->explicit_exec_sibling,initial->exec_sibling.text)) return false;
    }
    state->pending_exec=initial->has_purported_exec_pending && initial->purported_exec_pending;
    if (state->pending_exec) {
        if (initial->purported_exec_entry.kind!=OBS_VALUE_TEXT || state->registered_count!=1U ||
            !copy_token(state->exec_task,initial->purported_exec_entry.text)) return false;
        int exec_id=task_index(state->exec_task);
        if (exec_id<0 || !state->registered[(size_t)exec_id]) return false;
    }
    state->pending_relevant=has_assumption(initial,"RELEVANT_ENTRY_PENDING");
    if ((!state->pending_relevant && (initial->pending_entry.kind==OBS_VALUE_TEXT || initial->pending_pair.kind==OBS_VALUE_TEXT)) ||
        (state->pending_relevant && state->pending_exec)) return false;
    if (state->pending_relevant) {
        if (initial->pending_entry.kind!=OBS_VALUE_TEXT || initial->pending_pair.kind!=OBS_VALUE_TEXT ||
            !copy_token(state->pending_task,initial->pending_entry.text) ||
            !copy_token(state->pending_pair,initial->pending_pair.text)) return false;
    }
    if (state->pending_relevant) {
        int pending=task_index(state->pending_task);
        if (pending<0 || !state->registered[(size_t)pending] || !initial->has_pending_conditions ||
            !initial->siblings_stopped || !initial->path_held || !initial->dirfd_held ||
            !initial->nofollow_chain_held || !initial->custody_held || !initial->root_cwd_namespace_bound) return false;
    }
    return true;
}

static const observer_scalar *fact(const observer_observation *o, const char *name)
{
    for (size_t i=0U;i<o->fact_count;i++) if (strcmp(o->facts[i].name,name)==0) return &o->facts[i].value;
    return NULL;
}
static bool fact_is(const observer_observation *o, const char *name, bool value)
{
    const observer_scalar *f=fact(o,name);
    return f!=NULL && f->kind==OBS_VALUE_BOOL && f->boolean==value;
}
static bool fact_number(const observer_observation *o, const char *name, uint64_t *value)
{
    const observer_scalar *f=fact(o,name);
    if (f==NULL || f->kind!=OBS_VALUE_INTEGER) return false;
    *value=f->integer;
    return true;
}
static bool binding_text(const observer_observation *o, size_t index, const char **value)
{
    if (index>=OBSERVER_BINDINGS || o->bindings[index].kind!=OBS_VALUE_TEXT) return false;
    *value=o->bindings[index].text;
    return true;
}
static bool fact_types_valid(const observer_observation *observation)
{
    static const char *const known[]={
        "registry_live", "leader", "options_installed", "siblings_stopped",
        "normal_running", "pending_capture", "custody_held", "root_cwd_namespace_bound",
        "lookup_chain_held", "entry_intent_held", "exec_fd_held", "exec_event_count",
        "event_order_valid", "former_tid_valid", "child_stop_verified", "sharing_flags_bound",
        "tgid_valid", "return_attributable", "result_fd_bound", "metadata_hash_bound",
        "chain_stable", "record_committed", "pair_valid", "termination_only",
        "exit_status_bound", "death_matched", "first_unknown_retained", "normal_resume_denied",
        "kill_reap_requested", "guardian_receipt", "observation_complete", "observation_unambiguous",
        "signal_zero", "resume_result_known", "executable_bound", "interpreter_bound",
        "elf_supported", "external_custody_proved", "namespace_stable", "unresolved_class",
        "memory_bytes", "active_elapsed_ms", "reap_elapsed_ms", "same_start",
        "tasks", "records", "serialized_trace_bytes", "path_utf8_bytes",
        "path_codepoints", "provenance", "loss_detected", "retry_denied",
        "learning_denied", "observation_kind", "accepted_fatal_signal", "path_held",
        "dirfd_held", "nofollow_chain_held", "pre_post_chain_compared", "fd_metadata_before_after_bound",
        "record_capacity_reserved", "parent_event_stop_verified", "other_registered_tasks_stopped",
        "synthetic_operation_kind", "synthetic_nonrelevant_classification",
    };
    static const char *const numeric[]={"registry_live","normal_running","exec_event_count",
        "memory_bytes","active_elapsed_ms","reap_elapsed_ms","tasks","records",
        "serialized_trace_bytes","path_utf8_bytes","path_codepoints"};
    static const char *const textual[]={"unresolved_class","observation_kind","provenance",
        "synthetic_operation_kind","synthetic_nonrelevant_classification"};
    for (size_t i=0U;i<observation->fact_count;i++) {
        const observer_named_fact *item=&observation->facts[i];
        bool recognized=false;
        for (size_t j=0U;j<sizeof(known)/sizeof(known[0]);j++)
            if (strcmp(item->name,known[j])==0) recognized=true;
        if (!recognized) return false;
        if (item->value.kind==OBS_VALUE_NULL) continue;
        observer_value_kind expected=OBS_VALUE_BOOL;
        for (size_t j=0U;j<sizeof(numeric)/sizeof(numeric[0]);j++)
            if (strcmp(item->name,numeric[j])==0) expected=OBS_VALUE_INTEGER;
        for (size_t j=0U;j<sizeof(textual)/sizeof(textual[0]);j++)
            if (strcmp(item->name,textual[j])==0) expected=OBS_VALUE_TEXT;
        if (item->value.kind!=expected) return false;
    }
    return true;
}

static bool event_matches_transition(const observer_observation *o)
{
    const char *t=o->transition, *e=o->event;
    if (strcmp(t,"T01")==0) return strcmp(e,"INITIAL_SIGSTOP")==0;
    if (strcmp(t,"T02")==0) return strcmp(e,"RELEVANT_ENTRY")==0 || strcmp(e,"TRUNCATED_OBSERVATION")==0 || strcmp(e,"SIGNAL_OR_RESUME_FAILURE")==0;
    if (strcmp(t,"T03")==0) return strcmp(e,"RELEVANT_EXIT")==0 || strcmp(e,"LIMIT_ACCOUNTING")==0 || strcmp(e,"MISSING_OBSERVATION")==0 || strcmp(e,"AMBIGUOUS_OBSERVATION")==0;
    if (strcmp(t,"T04")==0) return strcmp(e,"NONRELEVANT_ENTRY")==0 || strcmp(e,"NONRELEVANT_EXIT")==0 || strcmp(e,"UNEXPECTED_TASK")==0;
    if (strcmp(t,"T05")==0) return strcmp(e,"FORK")==0 || strcmp(e,"CLONE")==0;
    if (strcmp(t,"T06")==0) return strcmp(e,"VFORK_ENTRY")==0 || strcmp(e,"VFORK_EVENT")==0;
    if (strcmp(t,"T07")==0) return strcmp(e,"EXEC_ENTRY")==0 || strcmp(e,"MISSING_OBSERVATION")==0;
    if (strcmp(t,"T08")==0) return strcmp(e,"EXEC_ENTRY")==0;
    if (strcmp(t,"T09")==0) return strcmp(e,"EXEC_EVENT")==0;
    if (strcmp(t,"T10")==0) return strcmp(e,"EXEC_EVENT")==0 || strcmp(e,"DETHREAD_OBSERVED")==0;
    if (strcmp(t,"T11")==0) return strcmp(e,"EXIT_EVENT")==0;
    if (strcmp(t,"T12")==0) return strcmp(e,"FINAL_DEATH")==0 || strcmp(e,"GUARDIAN_FAILURE")==0;
    if (strcmp(t,"T13")==0) return strcmp(e,"TERMINAL_HANDLING")==0 || strcmp(e,"GUARDIAN_FAILURE")==0 || strcmp(e,"OBSERVER_LOSS")==0 || strcmp(e,"ADMISSION_REFUSED")==0;
    return false;
}

static uint16_t synthetic_targets(const observer_state *state)
{
    uint16_t mask=0U;
    for (unsigned i=0U;i<OBSERVER_MAX_TASKS;i++)
        if (state->registered[i]) mask=(uint16_t)(mask | (uint16_t)(UINT16_C(1)<<i));
    return mask;
}

static void deny(observer_state *s, const observer_observation *o, observer_decision *d, const char *reason)
{
    observer_mark_unknown(&s->result,reason,o->ordinal);
    d->action="NO_RESUME";
    d->next_stop="TERMINAL_ONLY";
}

bool observer_finish_fragment(observer_state *state)
{
    if (state==NULL) return false;
    if (state->fragment_finished) return true;
    bool pending=state->awaiting_initial_exec_entry || state->pending_exec ||
                 state->pending_relevant || state->pending_nonrelevant;
    for (size_t i=0U;i<OBSERVER_MAX_TASKS;i++)
        if (state->exiting[i]) pending=true;
    if (pending) {
        uint32_t missing=state->last_ordinal==UINT32_MAX ? UINT32_MAX : state->last_ordinal+1U;
        observer_mark_unknown(&state->result,"OBSERVATION_MISSING",missing);
    }
    state->fragment_finished=true;
    return true;
}

/* The routine consumes only input observations and initial assumptions. It
 * never reads a case ID, expected outcome, or proposed fixture action. */
bool observer_step(observer_state *s, const observer_observation *o, observer_decision *d)
{
    if (s==NULL || o==NULL || d==NULL || s->fragment_finished || o->ordinal==0U) return false;
    d->action="NO_RESUME"; d->next_stop="TERMINAL_ONLY"; d->synthetic_target_mask=0U;
    if (s->last_ordinal==UINT32_MAX || o->ordinal!=s->last_ordinal+1U) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
    s->last_ordinal=o->ordinal;
    if (!fact_types_valid(o) || !event_matches_transition(o)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
    int tid=task_index(o->task);
    bool registered=tid>=0 && s->registered[(size_t)tid];
    if (s->result.unknown) {
        if (strcmp(o->transition,"T13")==0 && registered) { d->action="REQUEST_KILL_REAP"; d->synthetic_target_mask=synthetic_targets(s); }
        else if (strcmp(o->transition,"T11")==0 && registered && !s->exiting[(size_t)tid] &&
                 (s->registered_count==1U || fact_is(o,"siblings_stopped",true)) &&
                 fact_is(o,"termination_only",true) && fact_is(o,"exit_status_bound",true) && fact_is(o,"signal_zero",true)) {
            const char *pair;
            if (binding_text(o,7U,&pair) && copy_token(s->exit_pair[(size_t)tid],pair)) {
                s->exiting[(size_t)tid]=true; d->action="EXIT_DRAIN_ZERO"; d->next_stop="FINAL_DEATH";
            }
        } else if (strcmp(o->transition,"T12")==0 && registered && s->exiting[(size_t)tid] &&
                   (s->registered_count==1U || fact_is(o,"siblings_stopped",true)) && fact_is(o,"death_matched",true)) {
            const char *pair;
            if (binding_text(o,7U,&pair) && strcmp(pair,s->exit_pair[(size_t)tid])==0) {
                s->exiting[(size_t)tid]=false; s->registered[(size_t)tid]=false; s->registered_count--; d->action="REMOVE_AFTER_DEATH"; d->next_stop="NONE";
            }
        }
        return true;
    }
    if (s->awaiting_initial_exec_entry &&
        (strcmp(o->transition,"T07")!=0 || strcmp(o->event,"EXEC_ENTRY")!=0 ||
         strcmp(o->task,s->initial_exec_task)!=0)) {
        deny(s,o,d,strcmp(o->event,"MISSING_OBSERVATION")==0 ? "MISSING_EXEC_EVENT" : "OBSERVATION_AMBIGUOUS");
        return true;
    }
    if (strcmp(o->event,"ADMISSION_REFUSED")==0 && strcmp(o->task,"NO_TASK_OBSERVED")==0) { deny(s,o,d,"PROVENANCE_UNAVAILABLE"); return true; }
    if (!registered && strcmp(o->transition,"T05")!=0) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
    uint64_t number;
    if (fact_number(o,"memory_bytes",&number) && number>OBSERVER_MEMORY_BYTES) { deny(s,o,d,"MEMORY_LIMIT"); return true; }
    uint64_t active_elapsed=0U, reap_elapsed=0U;
    bool active_time=fact_number(o,"active_elapsed_ms",&active_elapsed);
    bool reap_time=fact_number(o,"reap_elapsed_ms",&reap_elapsed);
    if ((active_time || reap_time) && !fact_is(o,"same_start",true)) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
    if (active_time) {
        if (s->has_elapsed && active_elapsed<s->last_elapsed_ms) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        s->has_elapsed=true; s->last_elapsed_ms=active_elapsed;
        if (active_elapsed>=OBSERVER_ACTIVE_MS) { deny(s,o,d,"DEADLINE_EXPIRED"); return true; }
    }
    if (reap_time) {
        if (s->has_elapsed && reap_elapsed<s->last_elapsed_ms) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        s->has_elapsed=true; s->last_elapsed_ms=reap_elapsed;
        if (reap_elapsed>=OBSERVER_REAP_MS) { deny(s,o,d,"DEADLINE_EXPIRED"); return true; }
    }
    if ((fact_number(o,"tasks",&number) && number>OBSERVER_MAX_TASKS) ||
        (fact_number(o,"records",&number) && number>OBSERVER_MAX_RECORDS) ||
        (fact_number(o,"serialized_trace_bytes",&number) && number>OBSERVER_MAX_TRACE_BYTES) ||
        (fact_number(o,"path_utf8_bytes",&number) && number>OBSERVER_MAX_PATH_BYTES)) {
        deny(s,o,d,"EVIDENCE_OR_TASK_LIMIT"); return true;
    }
    if (fact_number(o,"tasks",&number) && number!=(uint64_t)s->registered_count) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
    if (fact_number(o,"normal_running",&number) && number>1U) { deny(s,o,d,"RESUME_OR_SIGNAL_AMBIGUITY"); return true; }
    if (fact_number(o,"records",&number)) {
        if (s->has_record_count && number<s->last_record_count) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        s->has_record_count=true; s->last_record_count=number;
    }
    if (fact_number(o,"serialized_trace_bytes",&number)) {
        if (s->has_trace_count && number<s->last_trace_count) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        s->has_trace_count=true; s->last_trace_count=number;
    }
    if (o->has_limit_attempt) {
        uint64_t limit;
        if (strcmp(o->limit_kind,"TASKS")==0) limit=OBSERVER_MAX_TASKS;
        else if (strcmp(o->limit_kind,"RECORDS")==0) limit=OBSERVER_MAX_RECORDS;
        else if (strcmp(o->limit_kind,"TRACE_BYTES")==0) limit=OBSERVER_MAX_TRACE_BYTES;
        else if (strcmp(o->limit_kind,"PATH_UTF8_BYTES")==0) limit=OBSERVER_MAX_PATH_BYTES;
        else { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        if (o->baseline_tasks!=s->registered_count || o->prior_value>limit ||
            (strcmp(o->limit_kind,"TASKS")==0 && (o->prior_value!=o->baseline_tasks ||
                task_index(o->candidate_task)>=0)) ||
            (strcmp(o->limit_kind,"RECORDS")==0 && o->prior_value!=o->baseline_records) ||
            (strcmp(o->limit_kind,"TRACE_BYTES")==0 && o->prior_value!=o->baseline_trace_bytes) ||
            o->baseline_records>OBSERVER_MAX_RECORDS || o->baseline_trace_bytes>OBSERVER_MAX_TRACE_BYTES ||
            !o->guard_before_reservation || o->reservation_performed || o->commit_performed) {
            deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true;
        }
        if (o->attempted_value<o->prior_value) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        uint64_t reserved;
        if (!observer_checked_reserve(o->prior_value,o->attempted_value-o->prior_value,limit,&reserved)) { deny(s,o,d,"EVIDENCE_OR_TASK_LIMIT"); return true; }
        if (reserved!=o->attempted_value) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
    }
    if (strcmp(o->event,"VFORK_ENTRY")==0 || strcmp(o->event,"VFORK_EVENT")==0) { deny(s,o,d,"UNSUPPORTED_VFORK"); return true; }
    if (strcmp(o->event,"DETHREAD_OBSERVED")==0) { deny(s,o,d,"UNSUPPORTED_DETHREAD"); return true; }
    if (strcmp(o->event,"MISSING_OBSERVATION")==0) { deny(s,o,d,strcmp(o->transition,"T07")==0?"MISSING_EXEC_EVENT":"OBSERVATION_MISSING"); return true; }
    if (strcmp(o->event,"TRUNCATED_OBSERVATION")==0) { deny(s,o,d,"OBSERVATION_TRUNCATED"); return true; }
    if (strcmp(o->event,"AMBIGUOUS_OBSERVATION")==0) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
    if (strcmp(o->event,"UNEXPECTED_TASK")==0) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
    if (strcmp(o->event,"SIGNAL_OR_RESUME_FAILURE")==0) { deny(s,o,d,"RESUME_OR_SIGNAL_AMBIGUITY"); return true; }
    if (strcmp(o->event,"OBSERVER_LOSS")==0) { deny(s,o,d,"OBSERVER_LOSS"); if (registered) { d->action="REQUEST_KILL_REAP"; d->synthetic_target_mask=synthetic_targets(s); } return true; }
    if (strcmp(o->event,"ADMISSION_REFUSED")==0) { deny(s,o,d,"PROVENANCE_UNAVAILABLE"); return true; }
    if (fact_is(o,"observation_complete",false)) { deny(s,o,d,"OBSERVATION_TRUNCATED"); return true; }
    if (fact_is(o,"observation_unambiguous",false)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
    if (fact_is(o,"loss_detected",true)) { deny(s,o,d,"OBSERVER_LOSS"); return true; }
    if (fact_is(o,"signal_zero",false) || fact_is(o,"resume_result_known",false)) { deny(s,o,d,"RESUME_OR_SIGNAL_AMBIGUITY"); return true; }
    if (registered && s->exiting[(size_t)tid] && strcmp(o->transition,"T12")!=0) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
    if (strcmp(o->transition,"T08")==0) {
        const observer_scalar *leader=fact(o,"leader");
        if (leader==NULL || leader->kind!=OBS_VALUE_BOOL) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        if (s->explicit_exec_sibling[0]!='\0' && strcmp(s->explicit_exec_sibling,o->task)==0) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
        if (leader->boolean && s->registered_count<2U) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
        deny(s,o,d,leader->boolean?"UNSUPPORTED_SIBLING_EXEC":"UNSUPPORTED_NONLEADER_EXEC"); return true;
    }
    if (strcmp(o->transition,"T10")==0) { deny(s,o,d,"EXEC_EVENT_ORDER"); return true; }
    if (strcmp(o->transition,"T05")==0) {
        const char *parent,*child,*stopped,*wait;
        if (s->pending_exec || s->pending_relevant || s->pending_nonrelevant) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        if (!binding_text(o,0U,&parent) || !binding_text(o,1U,&child) || !binding_text(o,2U,&stopped) || !binding_text(o,8U,&wait)) {
            deny(s,o,d,"LINKAGE_UNAVAILABLE"); return true;
        }
        int parent_id=task_index(parent), child_id=task_index(child);
        if (parent_id<0 || !s->registered[(size_t)parent_id]) { deny(s,o,d,"LINKAGE_UNREGISTERED"); return true; }
        if (strcmp(parent,wait)!=0 || strcmp(child,stopped)!=0 || strcmp(child,o->task)!=0 || child_id<0 || s->registered[(size_t)child_id]) {
            deny(s,o,d,"LINKAGE_MISMATCH"); return true;
        }
        if (s->registered_count>=OBSERVER_MAX_TASKS) { deny(s,o,d,"EVIDENCE_OR_TASK_LIMIT"); return true; }
        if (!fact_is(o,"child_stop_verified",true) || !fact_is(o,"sharing_flags_bound",true) || !fact_is(o,"tgid_valid",true) ||
            !fact_is(o,"siblings_stopped",true) || !fact_is(o,"parent_event_stop_verified",true) || !fact_is(o,"other_registered_tasks_stopped",true)) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        if (fact_number(o,"registry_live",&number) && number!=(uint64_t)s->registered_count+1U) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
        s->registered[(size_t)child_id]=true; s->registered_count++; d->action="WAIT_CHILD_STOP"; d->next_stop="BOTH_TASKS_STOPPED"; return true;
    }
    if (!registered) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
    if (strcmp(o->transition,"T01")==0) {
        if (o->ordinal!=1U || s->registered_count!=1U || !fact_number(o,"registry_live",&number) || number!=1U || !fact_is(o,"leader",true) || !fact_is(o,"options_installed",true) || !fact_is(o,"root_cwd_namespace_bound",true) || !fact_is(o,"signal_zero",true)) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        if (!copy_token(s->initial_exec_task,o->task)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        s->awaiting_initial_exec_entry=true;
        d->action="SYSCALL_ZERO"; d->next_stop="EXEC_ENTRY"; return true;
    }
    if (strcmp(o->transition,"T07")==0) {
        const char *entry;
        if (s->registered_count!=1U || s->pending_exec || s->pending_relevant || s->pending_nonrelevant || !fact_is(o,"leader",true) || !fact_is(o,"entry_intent_held",true) ||
            !binding_text(o,3U,&entry) || strcmp(entry,o->task)!=0 || !copy_token(s->exec_task,o->task)) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        const observer_scalar *kind=fact(o,"observation_kind");
        if (kind==NULL || kind->kind!=OBS_VALUE_TEXT ||
            (strcmp(kind->text,"EXECVE")!=0 && strcmp(kind->text,"EXECVEAT")!=0 && strcmp(kind->text,"EXECVEAT_EMPTY_PATH")!=0)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        if (strcmp(kind->text,"EXECVE")!=0 && !fact_is(o,"exec_fd_held",true)) { deny(s,o,d,"EXEC_IDENTITY_UNPROVED"); return true; }
        s->awaiting_initial_exec_entry=false; s->pending_exec=true; d->action="SYSCALL_ZERO"; d->next_stop="EXEC_EVENT"; return true;
    }
    if (strcmp(o->transition,"T09")==0) {
        const char *entry,*former;
        if (!binding_text(o,3U,&entry) || !binding_text(o,4U,&former)) { deny(s,o,d,"LINKAGE_UNAVAILABLE"); return true; }
        if (!s->pending_exec || s->registered_count!=1U || strcmp(entry,s->exec_task)!=0 || strcmp(former,entry)!=0 || strcmp(o->task,entry)!=0) { deny(s,o,d,"LINKAGE_MISMATCH"); return true; }
        if (!fact_is(o,"executable_bound",true) || !fact_is(o,"elf_supported",true) || !fact_is(o,"interpreter_bound",true)) { deny(s,o,d,"EXEC_IDENTITY_UNPROVED"); return true; }
        if (!fact_is(o,"event_order_valid",true) || !fact_is(o,"former_tid_valid",true) || !fact_number(o,"exec_event_count",&number) || number!=1U || !fact_number(o,"registry_live",&number) || number!=1U) { deny(s,o,d,"EXEC_EVENT_ORDER"); return true; }
        s->pending_exec=false; d->action="HOLD_AND_BIND"; d->next_stop="SCHEDULER_DECISION"; return true;
    }
    if (strcmp(o->transition,"T02")==0) {
        const observer_scalar *ns=fact(o,"namespace_stable"), *unresolved=fact(o,"unresolved_class");
        if ((ns!=NULL && ns->kind==OBS_VALUE_BOOL && !ns->boolean) || (unresolved!=NULL && unresolved->kind==OBS_VALUE_TEXT)) { deny(s,o,d,"UNSUPPORTED_OBJECT_OR_NAMESPACE"); return true; }
        if (s->pending_exec || s->pending_relevant || s->pending_nonrelevant || !fact_is(o,"siblings_stopped",true) || !fact_is(o,"custody_held",true) || !fact_is(o,"lookup_chain_held",true) || !fact_is(o,"path_held",true) || !fact_is(o,"dirfd_held",true) || !fact_is(o,"nofollow_chain_held",true) || !fact_is(o,"root_cwd_namespace_bound",true) || !fact_is(o,"external_custody_proved",true)) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        const observer_scalar *kind=fact(o,"observation_kind");
        if (kind==NULL || kind->kind!=OBS_VALUE_TEXT ||
            (strcmp(kind->text,"OPEN")!=0 && strcmp(kind->text,"OPENAT")!=0 &&
             strcmp(kind->text,"OPENAT2")!=0 && strcmp(kind->text,"CREAT")!=0 &&
             strcmp(kind->text,"MEMFD_CREATE")!=0)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        /* No reviewed positive semantics exist for these operations. */
        if (strcmp(kind->text,"OPENAT2")==0 || strcmp(kind->text,"MEMFD_CREATE")==0) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        const char *pair,*entry;
        if (!binding_text(o,5U,&entry) || !binding_text(o,7U,&pair) || strcmp(entry,o->task)!=0 || !copy_token(s->pending_task,entry) || !copy_token(s->pending_pair,pair)) { deny(s,o,d,"LINKAGE_UNAVAILABLE"); return true; }
        s->pending_relevant=true; d->action="SYSCALL_ZERO"; d->next_stop="CALLER_EXIT_OR_DECLARED_EVENT"; return true;
    }
    if (strcmp(o->transition,"T03")==0) {
        const char *entry,*exit_task,*pair;
        if (!binding_text(o,5U,&entry) || !binding_text(o,6U,&exit_task) || !binding_text(o,7U,&pair)) { deny(s,o,d,"LINKAGE_UNAVAILABLE"); return true; }
        if (!s->pending_relevant || strcmp(entry,s->pending_task)!=0 || strcmp(exit_task,entry)!=0 || strcmp(pair,s->pending_pair)!=0 || strcmp(o->task,entry)!=0) { deny(s,o,d,"LINKAGE_MISMATCH"); return true; }
        if (fact_is(o,"chain_stable",false)) { deny(s,o,d,"CUSTODY_DRIFT"); return true; }
        if (!fact_is(o,"siblings_stopped",true) || !fact_is(o,"return_attributable",true) || !fact_is(o,"chain_stable",true) || !fact_is(o,"record_committed",true) || !fact_is(o,"pre_post_chain_compared",true) || !fact_is(o,"record_capacity_reserved",true)) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        if (o->syscall_result_present && o->syscall_failed) {
            /* A failed call must not carry a fabricated result descriptor. */
            if (!fact_is(o,"result_fd_bound",false) || !fact_is(o,"metadata_hash_bound",false) ||
                !fact_is(o,"fd_metadata_before_after_bound",false)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
        } else if (!fact_is(o,"result_fd_bound",true) || !fact_is(o,"metadata_hash_bound",true) ||
                   !fact_is(o,"fd_metadata_before_after_bound",true)) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        if (s->record_accounting_started != o->record_size_present) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        if (o->record_size_present) {
            observer_record_totals totals = { s->accounted_records, s->accounted_trace_bytes };
            if (!observer_record_commit(&totals, o->record_encoded_bytes, o->record_framing_bytes)) { deny(s,o,d,"EVIDENCE_OR_TASK_LIMIT"); return true; }
            uint64_t observed;
            if ((fact_number(o,"records",&observed) && observed!=totals.records) ||
                (fact_number(o,"serialized_trace_bytes",&observed) && observed!=totals.trace_bytes)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
            s->accounted_records = totals.records; s->accounted_trace_bytes = totals.trace_bytes;
        }
        s->pending_relevant=false; d->action="HOLD_AND_BIND"; d->next_stop="SCHEDULER_DECISION"; return true;
    }
    if (strcmp(o->transition,"T04")==0) {
        if (strcmp(o->event,"NONRELEVANT_ENTRY")==0) {
            const observer_scalar *kind=fact(o,"synthetic_operation_kind");
            const observer_scalar *classification=fact(o,"synthetic_nonrelevant_classification");
            if (fact_is(o,"namespace_stable",false)) { deny(s,o,d,"UNSUPPORTED_OBJECT_OR_NAMESPACE"); return true; }
            if (kind==NULL || kind->kind!=OBS_VALUE_TEXT || classification==NULL ||
                classification->kind!=OBS_VALUE_TEXT || !fact_is(o,"namespace_stable",true)) {
                deny(s,o,d,"OBSERVATION_MISSING"); return true;
            }
            /* These are v3 fictional symbols only, never a production syscall allowlist. */
            if (strcmp(kind->text,"FICTIONAL_OP_A")!=0 || strcmp(classification->text,"FICTIONAL_NONRELEVANT")!=0) {
                deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true;
            }
            if (s->pending_exec || s->pending_relevant || s->pending_nonrelevant ||
                !fact_is(o,"pending_capture",false) || !fact_number(o,"normal_running",&number) || number!=1U) {
                deny(s,o,d,"OBSERVATION_MISSING"); return true;
            }
            const char *entry,*pair;
            if (!binding_text(o,5U,&entry) || !binding_text(o,7U,&pair)) { deny(s,o,d,"LINKAGE_UNAVAILABLE"); return true; }
            if (strcmp(entry,o->task)!=0) { deny(s,o,d,"LINKAGE_MISMATCH"); return true; }
            if (!copy_token(s->pending_task,entry) || !copy_token(s->pending_pair,pair)) { deny(s,o,d,"OBSERVATION_AMBIGUOUS"); return true; }
            s->pending_nonrelevant=true; d->action="SYSCALL_ZERO"; d->next_stop="PAIRED_SYSCALL_STOP"; return true;
        }
        if (strcmp(o->event,"NONRELEVANT_EXIT")==0 && s->pending_nonrelevant && strcmp(s->pending_task,o->task)==0 && fact_is(o,"pair_valid",true) && fact_is(o,"loss_detected",false)) {
            const char *entry,*exit_task,*pair;
            if (!binding_text(o,5U,&entry) || !binding_text(o,6U,&exit_task) || !binding_text(o,7U,&pair)) { deny(s,o,d,"LINKAGE_UNAVAILABLE"); return true; }
            if (strcmp(entry,s->pending_task)!=0 || strcmp(exit_task,entry)!=0 || strcmp(pair,s->pending_pair)!=0) { deny(s,o,d,"LINKAGE_MISMATCH"); return true; }
            s->pending_nonrelevant=false; d->action="HOLD_AND_BIND"; d->next_stop="SCHEDULER_DECISION"; return true;
        }
        deny(s,o,d,"REGISTRY_MISMATCH"); return true;
    }
    if (strcmp(o->transition,"T11")==0) {
        if (s->pending_exec) { deny(s,o,d,"SIBLING_EXIT_DURING_EXEC"); return true; }
        if (s->pending_relevant || s->pending_nonrelevant) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        if (fact_number(o,"registry_live",&number) && number!=(uint64_t)s->registered_count) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
        if (!fact_is(o,"termination_only",true) || !fact_is(o,"exit_status_bound",true) || !fact_is(o,"signal_zero",true) || (s->registered_count>1U && !fact_is(o,"siblings_stopped",true))) { deny(s,o,d,"OBSERVATION_MISSING"); return true; }
        const char *pair;
        if (!binding_text(o,7U,&pair) || !copy_token(s->exit_pair[(size_t)tid],pair)) { deny(s,o,d,"LINKAGE_UNAVAILABLE"); return true; }
        s->exiting[(size_t)tid]=true; d->action="EXIT_DRAIN_ZERO"; d->next_stop="FINAL_DEATH"; return true;
    }
    if (strcmp(o->transition,"T12")==0) {
        if (!s->exiting[(size_t)tid] || !fact_is(o,"death_matched",true) || (s->registered_count>1U && !fact_is(o,"siblings_stopped",true))) { deny(s,o,d,"GUARDIAN_REAP_UNPROVED"); return true; }
        if (fact_number(o,"registry_live",&number) && number+1U!=(uint64_t)s->registered_count) { deny(s,o,d,"REGISTRY_MISMATCH"); return true; }
        const char *pair;
        if (!binding_text(o,7U,&pair) || strcmp(pair,s->exit_pair[(size_t)tid])!=0) { deny(s,o,d,"LINKAGE_MISMATCH"); return true; }
        s->exiting[(size_t)tid]=false; s->registered[(size_t)tid]=false; s->registered_count--; d->action="REMOVE_AFTER_DEATH"; d->next_stop="NONE"; return true;
    }
    deny(s,o,d,"OBSERVATION_AMBIGUOUS");
    return true;
}
