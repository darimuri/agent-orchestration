#include "observer.h"

#include <string.h>

/* Lexical scanning precedes the closed v3 schema and inventory checks below. */
#define MAX_KEYS 64U
#define KEY_BYTES 128U
#define STRING_BYTES 4096U
#define ARRAY_ITEMS 4096U
#define MAX_JSON_INTEGER UINT64_C(9007199254740991)

typedef struct {
    const unsigned char *data;
    size_t length;
    size_t cursor;
    unsigned depth;
    unsigned tokens;
} parser;

typedef struct {
    unsigned char bytes[KEY_BYTES];
    size_t length;
} object_key;

void observer_json_init(observer_json_input *input)
{
    if (input != NULL) {
        input->length = 0U;
        input->failed = false;
    }
}

bool observer_json_feed(observer_json_input *input, const unsigned char *bytes,
                        size_t length)
{
    if (input == NULL || input->failed || (bytes == NULL && length != 0U)) {
        return false;
    }
    if (input->length > OBSERVER_INPUT_CAP || length > OBSERVER_INPUT_CAP - input->length) {
        input->failed = true;
        return false;
    }
    if (length != 0U) {
        memcpy(input->bytes + input->length, bytes, length);
    }
    input->length += length;
    return true;
}

static void whitespace(parser *p)
{
    while (p->cursor < p->length) {
        unsigned char c = p->data[p->cursor];
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            break;
        }
        p->cursor++;
    }
}

static int hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static bool hex4(parser *p, uint32_t *value)
{
    uint32_t n = 0U;
    if (p->length - p->cursor < 4U) return false;
    for (unsigned i = 0U; i < 4U; i++) {
        int digit = hex_digit(p->data[p->cursor++]);
        if (digit < 0) return false;
        n = (n << 4U) | (uint32_t)digit;
    }
    *value = n;
    return true;
}

static bool utf8_codepoint(parser *p, uint32_t *value)
{
    unsigned char lead = p->data[p->cursor++];
    uint32_t n;
    unsigned rest;
    uint32_t minimum;
    if (lead < 0x80U) { *value = lead; return true; }
    if (lead >= 0xc2U && lead <= 0xdfU) {
        n = (uint32_t)(lead & 0x1fU); rest = 1U; minimum = 0x80U;
    } else if (lead >= 0xe0U && lead <= 0xefU) {
        n = (uint32_t)(lead & 0x0fU); rest = 2U; minimum = 0x800U;
    } else if (lead >= 0xf0U && lead <= 0xf4U) {
        n = (uint32_t)(lead & 0x07U); rest = 3U; minimum = 0x10000U;
    } else return false;
    if (p->length - p->cursor < (size_t)rest) return false;
    for (unsigned i = 0U; i < rest; i++) {
        unsigned char c = p->data[p->cursor++];
        if ((c & 0xc0U) != 0x80U) return false;
        n = (n << 6U) | (uint32_t)(c & 0x3fU);
    }
    if (n < minimum || n > 0x10ffffU || (n >= 0xd800U && n <= 0xdfffU)) return false;
    *value = n;
    return true;
}

static bool append_codepoint(object_key *out, size_t *length, uint32_t n)
{
    unsigned char encoded[4];
    size_t count;
    if (n <= 0x7fU) { encoded[0] = (unsigned char)n; count = 1U; }
    else if (n <= 0x7ffU) {
        encoded[0] = (unsigned char)(0xc0U | (n >> 6U));
        encoded[1] = (unsigned char)(0x80U | (n & 0x3fU)); count = 2U;
    } else if (n <= 0xffffU) {
        encoded[0] = (unsigned char)(0xe0U | (n >> 12U));
        encoded[1] = (unsigned char)(0x80U | ((n >> 6U) & 0x3fU));
        encoded[2] = (unsigned char)(0x80U | (n & 0x3fU)); count = 3U;
    } else {
        encoded[0] = (unsigned char)(0xf0U | (n >> 18U));
        encoded[1] = (unsigned char)(0x80U | ((n >> 12U) & 0x3fU));
        encoded[2] = (unsigned char)(0x80U | ((n >> 6U) & 0x3fU));
        encoded[3] = (unsigned char)(0x80U | (n & 0x3fU)); count = 4U;
    }
    if (*length > STRING_BYTES - count || (out != NULL && *length > KEY_BYTES - count)) return false;
    if (out != NULL) memcpy(out->bytes + *length, encoded, count);
    *length += count;
    return true;
}

static bool string_value(parser *p, object_key *out)
{
    size_t count = 0U;
    if (p->cursor >= p->length || p->data[p->cursor++] != '"') return false;
    while (p->cursor < p->length) {
        uint32_t n;
        unsigned char c = p->data[p->cursor];
        if (c == '"') {
            p->cursor++;
            if (out != NULL) out->length = count;
            return true;
        }
        if (c < 0x20U) return false;
        if (c == '\\') {
            p->cursor++;
            if (p->cursor >= p->length) return false;
            c = p->data[p->cursor++];
            switch (c) {
            case '"': n = '"'; break;
            case '\\': n = '\\'; break;
            case '/': n = '/'; break;
            case 'b': n = '\b'; break;
            case 'f': n = '\f'; break;
            case 'n': n = '\n'; break;
            case 'r': n = '\r'; break;
            case 't': n = '\t'; break;
            case 'u':
                if (!hex4(p, &n)) return false;
                if (n >= 0xd800U && n <= 0xdbffU) {
                    uint32_t low;
                    if (p->length - p->cursor < 6U || p->data[p->cursor] != '\\' || p->data[p->cursor + 1U] != 'u') return false;
                    p->cursor += 2U;
                    if (!hex4(p, &low) || low < 0xdc00U || low > 0xdfffU) return false;
                    n = 0x10000U + ((n - 0xd800U) << 10U) + (low - 0xdc00U);
                } else if (n >= 0xdc00U && n <= 0xdfffU) return false;
                break;
            default: return false;
            }
        } else if (!utf8_codepoint(p, &n)) return false;
        if (!append_codepoint(out, &count, n)) return false;
    }
    return false;
}

static bool value(parser *p);

static bool object(parser *p)
{
    object_key keys[MAX_KEYS];
    size_t count = 0U;
    p->cursor++;
    whitespace(p);
    if (p->cursor < p->length && p->data[p->cursor] == '}') { p->cursor++; return true; }
    for (;;) {
        if (count == MAX_KEYS || !string_value(p, &keys[count])) return false;
        for (size_t i = 0U; i < count; i++) {
            if (keys[i].length == keys[count].length &&
                memcmp(keys[i].bytes, keys[count].bytes, keys[i].length) == 0) return false;
        }
        count++;
        whitespace(p);
        if (p->cursor >= p->length || p->data[p->cursor++] != ':') return false;
        whitespace(p);
        if (!value(p)) return false;
        whitespace(p);
        if (p->cursor >= p->length) return false;
        unsigned char delimiter = p->data[p->cursor++];
        if (delimiter == '}') return true;
        if (delimiter != ',') return false;
        whitespace(p);
    }
}

static bool array(parser *p)
{
    size_t count = 0U;
    p->cursor++;
    whitespace(p);
    if (p->cursor < p->length && p->data[p->cursor] == ']') { p->cursor++; return true; }
    for (;;) {
        if (++count > ARRAY_ITEMS || !value(p)) return false;
        whitespace(p);
        if (p->cursor >= p->length) return false;
        unsigned char delimiter = p->data[p->cursor++];
        if (delimiter == ']') return true;
        if (delimiter != ',') return false;
        whitespace(p);
    }
}

static bool integer(parser *p)
{
    uint64_t number = 0U;
    size_t start = p->cursor;
    if (p->data[p->cursor] == '0') {
        p->cursor++;
        return p->cursor == p->length || p->data[p->cursor] < '0' || p->data[p->cursor] > '9';
    }
    while (p->cursor < p->length && p->data[p->cursor] >= '0' && p->data[p->cursor] <= '9') {
        uint64_t digit = (uint64_t)(p->data[p->cursor++] - '0');
        if (number > (MAX_JSON_INTEGER - digit) / UINT64_C(10)) return false;
        number = number * UINT64_C(10) + digit;
    }
    return p->cursor > start;
}

static bool literal(parser *p, const char *word, size_t length)
{
    if (p->length - p->cursor < length || memcmp(p->data + p->cursor, word, length) != 0) return false;
    p->cursor += length;
    return true;
}

static bool value(parser *p)
{
    if (p->cursor >= p->length || p->tokens >= OBSERVER_JSON_MAX_TOKENS || p->depth >= OBSERVER_JSON_MAX_DEPTH) return false;
    p->tokens++;
    p->depth++;
    unsigned char c = p->data[p->cursor];
    bool valid;
    if (c == '{') valid = object(p);
    else if (c == '[') valid = array(p);
    else if (c == '"') valid = string_value(p, NULL);
    else if (c >= '0' && c <= '9') valid = integer(p);
    else if (c == 't') valid = literal(p, "true", 4U);
    else if (c == 'f') valid = literal(p, "false", 5U);
    else if (c == 'n') valid = literal(p, "null", 4U);
    else valid = false;
    p->depth--;
    return valid;
}

bool observer_json_finish(observer_json_input *input)
{
    if (input == NULL || input->failed) return false;
    parser p = { input->bytes, input->length, 0U, 0U, 0U };
    whitespace(&p);
    bool valid = value(&p);
    whitespace(&p);
    if (!valid || p.cursor != p.length) input->failed = true;
    return !input->failed;
}

/* Frozen schema data, embedded at authoring time. No network resolution. */
static const char v3_schema[] =
    "{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"$id\":\"urn:age75:g2:sy"
    "nthetic-evidence:v3\",\"title\":\"AGE75 G2 v3 static synthetic evidence erratum\",\"$c"
    "omment\":\"Static synthetic erratum only; no execution or validation result. See a"
    "ge75-g2-erratum-v3.md.\",\"type\":\"object\",\"additionalProperties\":false,\"required\":"
    "[\"schema_version\",\"repository\",\"base_sha\",\"plan_sha256\",\"synthetic\",\"validation_"
    "status\",\"limits\",\"cases\",\"v1_binding\",\"v2_binding\"],\"properties\":{\"schema_versio"
    "n\":{\"const\":3},\"repository\":{\"const\":\"darimuri/agent-orchestration\"},\"base_sha\":"
    "{\"const\":\"1432d1fa496f999e646fe0f9c7a095ba9523832b\"},\"plan_sha256\":{\"const\":\"145"
    "c8f7ea205267aa3b7f509baaedf422496423922222dfce2b1ff1243e5aa84\"},\"synthetic\":{\"co"
    "nst\":true},\"validation_status\":{\"const\":\"NOT_RUN\"},\"limits\":{\"$ref\":\"#/$defs/lim"
    "its\"},\"cases\":{\"$comment\":\"Structural count bound only. Future semantic review m"
    "ust require distinct case_id values, exact coverage and agreement with the expec"
    "ted oracle. No validation was run.\",\"type\":\"array\",\"minItems\":1,\"maxItems\":64,\"i"
    "tems\":{\"$ref\":\"#/$defs/case\"}},\"v1_binding\":{\"$ref\":\"#/$defs/v1_binding\"},\"v2_bi"
    "nding\":{\"$ref\":\"#/$defs/v2_binding\"}},\"$defs\":{\"limits\":{\"$comment\":\"Constants b"
    "ind policy, not measurements. Future runtime must enforce aggregate observer-plu"
    "s-workload memory, one monotonic start for both deadlines, total live tasks/reco"
    "rds/actual serialized trace bytes, and encoded UTF-8 path bytes. String lengths "
    "and scalar claims do not prove these limits.\",\"type\":\"object\",\"additionalPropert"
    "ies\":false,\"required\":[\"memory_bytes\",\"active_seconds\",\"reap_seconds\",\"deadline_"
    "origin\",\"tasks\",\"records\",\"serialized_trace_bytes\",\"path_utf8_bytes\"],\"propertie"
    "s\":{\"memory_bytes\":{\"const\":67108864},\"active_seconds\":{\"const\":10},\"reap_second"
    "s\":{\"const\":11},\"deadline_origin\":{\"const\":\"SAME_START\"},\"tasks\":{\"const\":16},\"r"
    "ecords\":{\"const\":4096},\"serialized_trace_bytes\":{\"const\":262144},\"path_utf8_byte"
    "s\":{\"const\":4096}}},\"module\":{\"enum\":[\"M1\",\"M2\",\"M3\",\"M4\",\"M5\",\"M6\",\"M7\",\"M8\"]},"
    "\"transition\":{\"enum\":[\"T01\",\"T02\",\"T03\",\"T04\",\"T05\",\"T06\",\"T07\",\"T08\",\"T09\",\"T10"
    "\",\"T11\",\"T12\",\"T13\"]},\"invariant\":{\"enum\":[\"I01\",\"I02\",\"I03\",\"I04\",\"I05\",\"I06\"]}"
    ",\"unavailable\":{\"enum\":[\"NOT_OBSERVED\",\"NOT_APPLICABLE\",\"TRUNCATED\",\"AMBIGUOUS\","
    "\"SYNTHETIC_NO_REAL_IDENTITY\"]},\"reason\":{\"enum\":[\"ACCOUNTED_SYNTHETIC_FRAGMENT\","
    "\"UNSUPPORTED_VFORK\",\"UNSUPPORTED_SIBLING_EXEC\",\"UNSUPPORTED_NONLEADER_EXEC\",\"UNS"
    "UPPORTED_DETHREAD\",\"SIBLING_EXIT_DURING_EXEC\",\"MISSING_EXEC_EVENT\",\"EXEC_EVENT_O"
    "RDER\",\"OBSERVATION_MISSING\",\"OBSERVATION_TRUNCATED\",\"OBSERVATION_AMBIGUOUS\",\"REG"
    "ISTRY_MISMATCH\",\"RESUME_OR_SIGNAL_AMBIGUITY\",\"CUSTODY_DRIFT\",\"EXEC_IDENTITY_UNPR"
    "OVED\",\"UNSUPPORTED_OBJECT_OR_NAMESPACE\",\"MEMORY_LIMIT\",\"DEADLINE_EXPIRED\",\"EVIDE"
    "NCE_OR_TASK_LIMIT\",\"GUARDIAN_REAP_UNPROVED\",\"OBSERVER_LOSS\",\"PROVENANCE_UNAVAILA"
    "BLE\",\"LINKAGE_UNAVAILABLE\",\"LINKAGE_MISMATCH\",\"LINKAGE_UNREGISTERED\"]},\"fact\":{\""
    "$comment\":\"Bounded fictional scalar assertion only. Future semantic checks must "
    "reject duplicate/missing/contradictory facts and wrong name-specific types or un"
    "its. Over-limit measurements are intentionally representable as UNKNOWN evidence"
    ". Null always has an explicit unavailable reason.\",\"type\":\"object\",\"additionalPr"
    "operties\":false,\"required\":[\"name\",\"value\",\"unavailable_reason\"],\"properties\":{\""
    "name\":{\"enum\":[\"registry_live\",\"leader\",\"options_installed\",\"siblings_stopped\",\""
    "normal_running\",\"pending_capture\",\"custody_held\",\"root_cwd_namespace_bound\",\"loo"
    "kup_chain_held\",\"entry_intent_held\",\"exec_fd_held\",\"exec_event_count\",\"event_ord"
    "er_valid\",\"former_tid_valid\",\"child_stop_verified\",\"sharing_flags_bound\",\"tgid_v"
    "alid\",\"return_attributable\",\"result_fd_bound\",\"metadata_hash_bound\",\"chain_stabl"
    "e\",\"record_committed\",\"pair_valid\",\"termination_only\",\"exit_status_bound\",\"death"
    "_matched\",\"first_unknown_retained\",\"normal_resume_denied\",\"kill_reap_requested\","
    "\"guardian_receipt\",\"observation_complete\",\"observation_unambiguous\",\"signal_zero"
    "\",\"resume_result_known\",\"executable_bound\",\"interpreter_bound\",\"elf_supported\",\""
    "external_custody_proved\",\"namespace_stable\",\"unresolved_class\",\"memory_bytes\",\"a"
    "ctive_elapsed_ms\",\"reap_elapsed_ms\",\"same_start\",\"tasks\",\"records\",\"serialized_t"
    "race_bytes\",\"path_utf8_bytes\",\"path_codepoints\",\"provenance\",\"loss_detected\",\"re"
    "try_denied\",\"learning_denied\",\"observation_kind\",\"accepted_fatal_signal\",\"path_h"
    "eld\",\"dirfd_held\",\"nofollow_chain_held\",\"pre_post_chain_compared\",\"fd_metadata_b"
    "efore_after_bound\",\"record_capacity_reserved\",\"parent_event_stop_verified\",\"othe"
    "r_registered_tasks_stopped\",\"synthetic_operation_kind\",\"synthetic_nonrelevant_cl"
    "assification\"]},\"value\":{\"oneOf\":[{\"type\":\"null\"},{\"type\":\"boolean\"},{\"type\":\"in"
    "teger\",\"minimum\":0,\"maximum\":9007199254740991},{\"type\":\"string\",\"minLength\":1,\"m"
    "axLength\":64,\"pattern\":\"^[A-Z][A-Z0-9_]*$\"}]},\"unavailable_reason\":{\"anyOf\":[{\"t"
    "ype\":\"null\"},{\"$ref\":\"#/$defs/unavailable\"}]}},\"allOf\":[{\"if\":{\"properties\":{\"va"
    "lue\":{\"type\":\"null\"}},\"required\":[\"value\"]},\"then\":{\"properties\":{\"unavailable_r"
    "eason\":{\"$ref\":\"#/$defs/unavailable\"}}},\"else\":{\"properties\":{\"unavailable_reaso"
    "n\":{\"type\":\"null\"}}}},{\"if\":{\"properties\":{\"name\":{\"const\":\"synthetic_operation_"
    "kind\"}},\"required\":[\"name\"]},\"then\":{\"properties\":{\"value\":{\"anyOf\":[{\"type\":\"nu"
    "ll\"},{\"const\":\"FICTIONAL_OP_A\"}]}}}},{\"if\":{\"properties\":{\"name\":{\"const\":\"synth"
    "etic_nonrelevant_classification\"}},\"required\":[\"name\"]},\"then\":{\"properties\":{\"v"
    "alue\":{\"anyOf\":[{\"type\":\"null\"},{\"const\":\"FICTIONAL_NONRELEVANT\"}]}}}},{\"if\":{\"p"
    "roperties\":{\"name\":{\"const\":\"namespace_stable\"}},\"required\":[\"name\"]},\"then\":{\"p"
    "roperties\":{\"value\":{\"anyOf\":[{\"type\":\"null\"},{\"type\":\"boolean\"}]}}}}]},\"identit"
    "y\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"value\",\"unavailabl"
    "e_reason\"],\"properties\":{\"value\":{\"type\":\"null\"},\"unavailable_reason\":{\"const\":\""
    "SYNTHETIC_NO_REAL_IDENTITY\"}}},\"observation\":{\"$comment\":\"Ordered by array posit"
    "ion. Future checks must require contiguous matching ordinals, correct task and e"
    "vent/pair sequence, named next stop, all preconditions and retained first UNKNOW"
    "N. No temporal kernel or custody validation is expressed or claimed here.\",\"type"
    "\":\"object\",\"additionalProperties\":false,\"required\":[\"ordinal\",\"transition_id\",\"e"
    "vent\",\"task_token\",\"real_identity\",\"proposed_action\",\"required_next_stop\",\"facts"
    "\",\"bindings\"],\"properties\":{\"ordinal\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":40"
    "96},\"transition_id\":{\"$ref\":\"#/$defs/transition\"},\"event\":{\"enum\":[\"INITIAL_SIGS"
    "TOP\",\"RELEVANT_ENTRY\",\"RELEVANT_EXIT\",\"NONRELEVANT_ENTRY\",\"NONRELEVANT_EXIT\",\"CL"
    "ONE\",\"FORK\",\"VFORK_ENTRY\",\"VFORK_EVENT\",\"EXEC_ENTRY\",\"EXEC_EVENT\",\"DETHREAD_OBSE"
    "RVED\",\"EXIT_EVENT\",\"FINAL_DEATH\",\"MISSING_OBSERVATION\",\"TRUNCATED_OBSERVATION\",\""
    "AMBIGUOUS_OBSERVATION\",\"UNEXPECTED_TASK\",\"SIGNAL_OR_RESUME_FAILURE\",\"LIMIT_ACCOU"
    "NTING\",\"GUARDIAN_FAILURE\",\"OBSERVER_LOSS\",\"ADMISSION_REFUSED\",\"TERMINAL_HANDLING"
    "\"]},\"task_token\":{\"enum\":[\"TASK_A\",\"TASK_B\",\"TASK_C\",\"NO_TASK_OBSERVED\"]},\"real_"
    "identity\":{\"$ref\":\"#/$defs/identity\"},\"proposed_action\":{\"enum\":[\"SYSCALL_ZERO\","
    "\"HOLD_AND_BIND\",\"WAIT_CHILD_STOP\",\"EXIT_DRAIN_ZERO\",\"REMOVE_AFTER_DEATH\",\"NO_RES"
    "UME\",\"REQUEST_KILL_REAP\"]},\"required_next_stop\":{\"enum\":[\"EXEC_ENTRY\",\"CALLER_EX"
    "IT_OR_DECLARED_EVENT\",\"PAIRED_SYSCALL_STOP\",\"BOTH_TASKS_STOPPED\",\"EXEC_EVENT\",\"S"
    "CHEDULER_DECISION\",\"FINAL_DEATH\",\"TERMINAL_ONLY\",\"NONE\"]},\"facts\":{\"type\":\"array"
    "\",\"minItems\":1,\"maxItems\":64,\"items\":{\"$ref\":\"#/$defs/fact\"}},\"bindings\":{\"$ref\""
    ":\"#/$defs/bindings\"},\"limit_attempt\":{\"type\":\"object\",\"additionalProperties\":fal"
    "se,\"required\":[\"kind\",\"prior_value\",\"attempted_value\",\"guard_checked_before_rese"
    "rvation\",\"reservation_performed\",\"commit_performed\",\"baseline\"],\"properties\":{\"k"
    "ind\":{\"enum\":[\"TASKS\",\"RECORDS\",\"TRACE_BYTES\",\"PATH_UTF8_BYTES\"]},\"prior_value\":"
    "{\"type\":\"integer\",\"minimum\":0,\"maximum\":262144},\"attempted_value\":{\"type\":\"integ"
    "er\",\"minimum\":0,\"maximum\":262145},\"candidate_task\":{\"const\":\"TASK_Q\"},\"guard_che"
    "cked_before_reservation\":{\"const\":true},\"reservation_performed\":{\"const\":false},"
    "\"commit_performed\":{\"const\":false},\"baseline\":{\"type\":\"object\",\"additionalProper"
    "ties\":false,\"required\":[\"live_tasks\",\"committed_records\",\"serialized_trace_bytes"
    "\"],\"properties\":{\"live_tasks\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":16},\"commi"
    "tted_records\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":4096},\"serialized_trace_by"
    "tes\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":262144}}}}}}},\"expected\":{\"$comment"
    "\":\"Static oracle proposal only; ACCOUNTED_FRAGMENT never means runtime PASS. The"
    " first-UNKNOWN ordinal must refer to the actual earliest violation under future "
    "semantic checks, and UNKNOWN must absorb every later observation. This schema do"
    "es not compute that result.\",\"type\":\"object\",\"additionalProperties\":false,\"requi"
    "red\":[\"classification\",\"reason_code\",\"first_unknown_ordinal\"],\"properties\":{\"cla"
    "ssification\":{\"enum\":[\"ACCOUNTED_FRAGMENT\",\"UNKNOWN\"]},\"reason_code\":{\"$ref\":\"#/"
    "$defs/reason\"},\"first_unknown_ordinal\":{\"anyOf\":[{\"type\":\"null\"},{\"type\":\"intege"
    "r\",\"minimum\":1,\"maximum\":4096}]}},\"allOf\":[{\"if\":{\"properties\":{\"classification\""
    ":{\"const\":\"ACCOUNTED_FRAGMENT\"}},\"required\":[\"classification\"]},\"then\":{\"propert"
    "ies\":{\"reason_code\":{\"const\":\"ACCOUNTED_SYNTHETIC_FRAGMENT\"},\"first_unknown_ordi"
    "nal\":{\"type\":\"null\"}}},\"else\":{\"properties\":{\"reason_code\":{\"not\":{\"const\":\"ACCO"
    "UNTED_SYNTHETIC_FRAGMENT\"}},\"first_unknown_ordinal\":{\"type\":\"integer\",\"minimum\":"
    "1,\"maximum\":4096}}}}]},\"case\":{\"type\":\"object\",\"additionalProperties\":false,\"req"
    "uired\":[\"case_id\",\"scope\",\"scenario\",\"responsibility_ids\",\"transition_ids\",\"inva"
    "riant_ids\",\"assumptions\",\"observations\",\"expected\",\"initial_state\"],\"properties\""
    ":{\"case_id\":{\"type\":\"string\",\"pattern\":\"^C(0[1-9]|[1-5][0-9]|6[0-4])$\"},\"scope\":"
    "{\"const\":\"SYNTHETIC_FRAGMENT\"},\"scenario\":{\"type\":\"string\",\"minLength\":1,\"maxLen"
    "gth\":96,\"pattern\":\"^[A-Z][A-Z0-9_]*$\"},\"responsibility_ids\":{\"type\":\"array\",\"min"
    "Items\":1,\"maxItems\":8,\"uniqueItems\":true,\"items\":{\"$ref\":\"#/$defs/module\"}},\"tra"
    "nsition_ids\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":13,\"uniqueItems\":true,\"item"
    "s\":{\"$ref\":\"#/$defs/transition\"}},\"invariant_ids\":{\"type\":\"array\",\"minItems\":1,\""
    "maxItems\":6,\"uniqueItems\":true,\"items\":{\"$ref\":\"#/$defs/invariant\"}},\"assumption"
    "s\":{\"type\":\"array\",\"minItems\":1,\"maxItems\":12,\"uniqueItems\":true,\"items\":{\"enum\""
    ":[\"NO_PRIOR_UNKNOWN\",\"ONE_STOPPED_LEADER\",\"TWO_STOPPED_TASKS\",\"ROOT_OPTIONS_INST"
    "ALLED\",\"CUSTODY_HELD_SYNTHETIC\",\"RELEVANT_ENTRY_PENDING\",\"SUPPORTED_EXEC_PENDING"
    "\",\"NO_CAPTURE_PENDING\",\"REGISTERED_EXIT_PENDING\",\"GUARDIAN_REVIEWED_SYNTHETIC\",\""
    "COMMON_START_SYNTHETIC\",\"NO_REAL_PREREQUISITES_ESTABLISHED\"]}},\"observations\":{\""
    "type\":\"array\",\"minItems\":1,\"maxItems\":4096,\"items\":{\"$ref\":\"#/$defs/observation\""
    "}},\"expected\":{\"$ref\":\"#/$defs/expected\"},\"initial_state\":{\"type\":\"object\",\"addi"
    "tionalProperties\":false,\"required\":[\"registered_tasks\",\"pending_entry_task\",\"pen"
    "ding_pair_token\"],\"properties\":{\"registered_tasks\":{\"type\":\"array\",\"maxItems\":16"
    ",\"uniqueItems\":true,\"items\":{\"enum\":[\"TASK_A\",\"TASK_B\",\"TASK_C\",\"TASK_D\",\"TASK_E"
    "\",\"TASK_F\",\"TASK_G\",\"TASK_H\",\"TASK_I\",\"TASK_J\",\"TASK_K\",\"TASK_L\",\"TASK_M\",\"TASK_"
    "N\",\"TASK_O\",\"TASK_P\"]}},\"pending_entry_task\":{\"$ref\":\"#/$defs/binding\"},\"pending"
    "_pair_token\":{\"$ref\":\"#/$defs/pair_binding\"},\"pending_entry_conditions\":{\"type\":"
    "\"object\",\"additionalProperties\":false,\"required\":[\"siblings_stopped\",\"path_held\""
    ",\"dirfd_held\",\"nofollow_chain_held\",\"custody_held\",\"root_cwd_namespace_bound\"],\""
    "properties\":{\"siblings_stopped\":{\"type\":\"boolean\"},\"path_held\":{\"type\":\"boolean\""
    "},\"dirfd_held\":{\"type\":\"boolean\"},\"nofollow_chain_held\":{\"type\":\"boolean\"},\"cust"
    "ody_held\":{\"type\":\"boolean\"},\"root_cwd_namespace_bound\":{\"type\":\"boolean\"}}},\"pu"
    "rported_exec_entry_task\":{\"$ref\":\"#/$defs/binding\"},\"purported_exec_event_pendin"
    "g\":{\"type\":\"boolean\"},\"exec_sibling_task\":{\"$ref\":\"#/$defs/binding\"},\"exec_sibli"
    "ng_same_thread_group\":{\"type\":\"boolean\"},\"registry_members_stopped\":{\"type\":\"boo"
    "lean\"}}}}},\"v1_binding\":{\"type\":\"object\",\"additionalProperties\":false,\"required\""
    ":[\"commit\",\"tree\",\"contract_sha256\",\"schema_sha256\",\"cases_sha256\"],\"properties\""
    ":{\"commit\":{\"const\":\"6f46c0b865b7da72718383f88c6055256bd373c8\"},\"tree\":{\"const\":"
    "\"365112949e20f26e22ff96522ffe7822c41f4869\"},\"contract_sha256\":{\"const\":\"65ba3c2b"
    "f3103926fdc267cd5981ddef8e9a4461898d33eee354d65990cfa7ab\"},\"schema_sha256\":{\"con"
    "st\":\"45980b33896069b36867c89c5c1201417cd58cd7499c0a4b746152298c79582b\"},\"cases_s"
    "ha256\":{\"const\":\"e77ecadd559cf1d4d746680ca7ae2c0be3dfec74865435b53db2b2250858aaf"
    "d\"}}},\"binding\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"value"
    "\",\"unavailable_reason\"],\"properties\":{\"value\":{\"anyOf\":[{\"type\":\"null\"},{\"enum\":"
    "[\"TASK_A\",\"TASK_B\",\"TASK_C\"]}]},\"unavailable_reason\":{\"anyOf\":[{\"type\":\"null\"},{"
    "\"$ref\":\"#/$defs/unavailable\"}]}},\"allOf\":[{\"if\":{\"properties\":{\"value\":{\"type\":\""
    "null\"}},\"required\":[\"value\"]},\"then\":{\"properties\":{\"unavailable_reason\":{\"$ref\""
    ":\"#/$defs/unavailable\"}}},\"else\":{\"properties\":{\"unavailable_reason\":{\"type\":\"nu"
    "ll\"}}}}]},\"pair_binding\":{\"type\":\"object\",\"additionalProperties\":false,\"required"
    "\":[\"value\",\"unavailable_reason\"],\"properties\":{\"value\":{\"anyOf\":[{\"type\":\"null\"}"
    ",{\"type\":\"string\",\"minLength\":1,\"maxLength\":32,\"pattern\":\"^[A-Z][A-Z0-9_]*$\"}]},"
    "\"unavailable_reason\":{\"anyOf\":[{\"type\":\"null\"},{\"$ref\":\"#/$defs/unavailable\"}]}}"
    ",\"allOf\":[{\"if\":{\"properties\":{\"value\":{\"type\":\"null\"}},\"required\":[\"value\"]},\"t"
    "hen\":{\"properties\":{\"unavailable_reason\":{\"$ref\":\"#/$defs/unavailable\"}}},\"else\""
    ":{\"properties\":{\"unavailable_reason\":{\"type\":\"null\"}}}}]},\"bindings\":{\"type\":\"ob"
    "ject\",\"additionalProperties\":false,\"required\":[\"parent_event_stop_task\",\"event_m"
    "essage_child_task\",\"child_initial_stop_task\",\"exec_entry_task\",\"exec_former_tid_"
    "task\",\"pending_entry_task\",\"exit_task\",\"pair_token\",\"parent_wait_task\"],\"propert"
    "ies\":{\"parent_event_stop_task\":{\"$ref\":\"#/$defs/binding\"},\"event_message_child_t"
    "ask\":{\"$ref\":\"#/$defs/binding\"},\"child_initial_stop_task\":{\"$ref\":\"#/$defs/bindi"
    "ng\"},\"exec_entry_task\":{\"$ref\":\"#/$defs/binding\"},\"exec_former_tid_task\":{\"$ref\""
    ":\"#/$defs/binding\"},\"pending_entry_task\":{\"$ref\":\"#/$defs/binding\"},\"exit_task\":"
    "{\"$ref\":\"#/$defs/binding\"},\"pair_token\":{\"$ref\":\"#/$defs/pair_binding\"},\"parent_"
    "wait_task\":{\"$ref\":\"#/$defs/binding\"}}},\"v2_binding\":{\"type\":\"object\",\"additiona"
    "lProperties\":false,\"required\":[\"commit\",\"tree\",\"amendment_sha256\",\"schema_sha256"
    "\",\"cases_sha256\"],\"properties\":{\"commit\":{\"const\":\"6c33b80abd81e40586d899e9b05b8"
    "18ccb19d5b1\"},\"tree\":{\"const\":\"9beadfc12b2c0094cf7ee897e1e36e5c17c419aa\"},\"amend"
    "ment_sha256\":{\"const\":\"f58f5d93c1eed6490ccefcdefa21d06e4933a572c89c0bb4d97106103"
    "6dcd4cc\"},\"schema_sha256\":{\"const\":\"0f0d61e8a07ab365e0fc0102648973329ba79b0e4fc7"
    "990f24f0800885a078ff\"},\"cases_sha256\":{\"const\":\"e50faa8919c2cd54f0f1c9282d765022"
    "0e1b973f78bbde993b963eec2af8ddd3\"}}}}}";

/* Fixed-size representation for the closed schema subset and one fixture. */
#define TREE_CAP 100000U
#define NONE UINT32_MAX

typedef enum { J_OBJECT, J_ARRAY, J_STRING, J_NUMBER, J_TRUE, J_FALSE, J_NULL } json_kind;
typedef struct {
    uint32_t start, end, first, next;
    json_kind kind;
} json_node;
typedef struct {
    const unsigned char *bytes;
    size_t length, cursor;
    json_node *nodes;
    uint32_t used, capacity;
} json_tree;

static json_node document_nodes[TREE_CAP];
static json_node schema_nodes[4096U];
static unsigned char validated_bytes[OBSERVER_INPUT_CAP];
static json_tree active_document;
static uint32_t active_root = NONE;

static void tree_ws(json_tree *t)
{
    while (t->cursor < t->length && (t->bytes[t->cursor] == ' ' || t->bytes[t->cursor] == '\n' ||
           t->bytes[t->cursor] == '\r' || t->bytes[t->cursor] == '\t')) t->cursor++;
}

static bool tree_value(json_tree *t, uint32_t *out, unsigned depth)
{
    tree_ws(t);
    if (depth >= OBSERVER_JSON_MAX_DEPTH || t->cursor >= t->length || t->used >= t->capacity || t->cursor > UINT32_MAX) return false;
    uint32_t id = t->used++;
    json_node *n = &t->nodes[id];
    n->start = (uint32_t)t->cursor;
    n->first = NONE;
    n->next = NONE;
    unsigned char c = t->bytes[t->cursor];
    if (c == '{' || c == '[') {
        n->kind = c == '{' ? J_OBJECT : J_ARRAY;
        unsigned char close = c == '{' ? '}' : ']';
        t->cursor++;
        tree_ws(t);
        uint32_t last = NONE;
        while (t->cursor < t->length && t->bytes[t->cursor] != close) {
            if (t->bytes[t->cursor] == ',' || t->bytes[t->cursor] == ':') { t->cursor++; continue; }
            uint32_t child;
            if (!tree_value(t, &child, depth + 1U)) return false;
            if (last == NONE) n->first = child; else t->nodes[last].next = child;
            last = child;
            tree_ws(t);
        }
        if (t->cursor >= t->length) return false;
        t->cursor++;
    } else if (c == '"') {
        n->kind = J_STRING;
        parser p = { t->bytes, t->length, t->cursor, 0U, 0U };
        if (!string_value(&p, NULL)) return false;
        t->cursor = p.cursor;
    } else if (c >= '0' && c <= '9') {
        n->kind = J_NUMBER;
        while (t->cursor < t->length && t->bytes[t->cursor] >= '0' && t->bytes[t->cursor] <= '9') t->cursor++;
    } else {
        const char *word;
        size_t len;
        if (c == 't') { n->kind = J_TRUE; word = "true"; len = 4U; }
        else if (c == 'f') { n->kind = J_FALSE; word = "false"; len = 5U; }
        else if (c == 'n') { n->kind = J_NULL; word = "null"; len = 4U; }
        else return false;
        if (t->length - t->cursor < len || memcmp(t->bytes + t->cursor, word, len) != 0) return false;
        t->cursor += len;
    }
    if (t->cursor > UINT32_MAX) return false;
    n->end = (uint32_t)t->cursor;
    *out = id;
    return true;
}

static bool tree_parse(json_tree *t, uint32_t *root)
{
    if (!tree_value(t, root, 0U)) return false;
    tree_ws(t);
    return t->cursor == t->length;
}

static bool decoded_string(const json_tree *t, uint32_t id, object_key *out)
{
    if (id == NONE || t->nodes[id].kind != J_STRING) return false;
    parser p = { t->bytes, t->length, t->nodes[id].start, 0U, 0U };
    return string_value(&p, out) && p.cursor == t->nodes[id].end;
}

static bool text_equal(const json_tree *t, uint32_t id, const char *text)
{
    object_key key;
    size_t length = strlen(text);
    return decoded_string(t, id, &key) && key.length == length && memcmp(key.bytes, text, length) == 0;
}

static bool scalar_equal(const json_tree *a, uint32_t ai, const json_tree *b, uint32_t bi)
{
    if (ai == NONE || bi == NONE || a->nodes[ai].kind != b->nodes[bi].kind) return false;
    if (a->nodes[ai].kind == J_STRING) {
        object_key x, y;
        return decoded_string(a, ai, &x) && decoded_string(b, bi, &y) && x.length == y.length && memcmp(x.bytes, y.bytes, x.length) == 0;
    }
    size_t al = (size_t)(a->nodes[ai].end - a->nodes[ai].start);
    size_t bl = (size_t)(b->nodes[bi].end - b->nodes[bi].start);
    return al == bl && memcmp(a->bytes + a->nodes[ai].start, b->bytes + b->nodes[bi].start, al) == 0;
}

static uint32_t member(const json_tree *t, uint32_t object_id, const char *name)
{
    if (object_id == NONE || t->nodes[object_id].kind != J_OBJECT) return NONE;
    uint32_t key = t->nodes[object_id].first;
    while (key != NONE) {
        uint32_t val = t->nodes[key].next;
        if (val == NONE) return NONE;
        if (text_equal(t, key, name)) return val;
        key = t->nodes[val].next;
    }
    return NONE;
}

static uint32_t matching_member(const json_tree *object_tree, uint32_t object_id,
                                const json_tree *key_tree, uint32_t key_id)
{
    if (object_id == NONE || object_tree->nodes[object_id].kind != J_OBJECT) return NONE;
    uint32_t key = object_tree->nodes[object_id].first;
    while (key != NONE) {
        uint32_t val = object_tree->nodes[key].next;
        if (val == NONE) return NONE;
        if (scalar_equal(object_tree, key, key_tree, key_id)) return val;
        key = object_tree->nodes[val].next;
    }
    return NONE;
}

static bool unsigned_number(const json_tree *t, uint32_t id, uint64_t *out)
{
    if (id == NONE || t->nodes[id].kind != J_NUMBER) return false;
    uint64_t n = 0U;
    for (uint32_t i = t->nodes[id].start; i < t->nodes[id].end; i++) {
        uint64_t digit = (uint64_t)(t->bytes[i] - '0');
        if (digit > 9U || n > (MAX_JSON_INTEGER - digit) / UINT64_C(10)) return false;
        n = n * UINT64_C(10) + digit;
    }
    *out = n;
    return true;
}

static bool allowed_pattern(const json_tree *schema, uint32_t pattern,
                            const json_tree *doc, uint32_t instance)
{
    object_key value;
    if (!decoded_string(doc, instance, &value)) return false;
    if (text_equal(schema, pattern, "^[A-Z][A-Z0-9_]*$")) {
        if (value.length == 0U || value.bytes[0] < 'A' || value.bytes[0] > 'Z') return false;
        for (size_t i = 1U; i < value.length; i++) {
            unsigned char c = value.bytes[i];
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) return false;
        }
        return true;
    }
    if (text_equal(schema, pattern, "^C(0[1-9]|[1-5][0-9]|6[0-4])$")) {
        if (value.length != 3U || value.bytes[0] != 'C' || value.bytes[1] < '0' || value.bytes[1] > '6' || value.bytes[2] < '0' || value.bytes[2] > '9') return false;
        unsigned n = (unsigned)(value.bytes[1] - '0') * 10U + (unsigned)(value.bytes[2] - '0');
        return n >= 1U && n <= 64U;
    }
    return false; /* Unknown patterns are never accepted. */
}

static bool schema_match(const json_tree *s, uint32_t si, const json_tree *d,
                         uint32_t di, unsigned depth);

static bool schema_array_choices(const json_tree *s, uint32_t choices, const json_tree *d,
                                 uint32_t di, unsigned depth, bool exactly_one)
{
    if (choices == NONE || s->nodes[choices].kind != J_ARRAY) return false;
    unsigned matches = 0U;
    for (uint32_t item = s->nodes[choices].first; item != NONE; item = s->nodes[item].next) {
        if (schema_match(s, item, d, di, depth + 1U)) matches++;
    }
    return exactly_one ? matches == 1U : matches != 0U;
}

static bool schema_match(const json_tree *s, uint32_t si, const json_tree *d,
                         uint32_t di, unsigned depth)
{
    if (depth > 64U || si == NONE || di == NONE || s->nodes[si].kind != J_OBJECT) return false;
    uint32_t n = member(s, si, "$ref");
    if (n != NONE) {
        object_key ref;
        static const char prefix[] = "#/$defs/";
        if (!decoded_string(s, n, &ref) || ref.length <= sizeof(prefix) - 1U ||
            memcmp(ref.bytes, prefix, sizeof(prefix) - 1U) != 0 || ref.length >= KEY_BYTES) return false;
        char name[KEY_BYTES + 1U];
        size_t len = ref.length - (sizeof(prefix) - 1U);
        memcpy(name, ref.bytes + sizeof(prefix) - 1U, len); name[len] = '\0';
        uint32_t definitions = member(s, 0U, "$defs");
        return schema_match(s, member(s, definitions, name), d, di, depth + 1U);
    }
    n = member(s, si, "type");
    if (n != NONE) {
        json_kind k = d->nodes[di].kind;
        bool ok = (text_equal(s,n,"object") && k == J_OBJECT) || (text_equal(s,n,"array") && k == J_ARRAY) ||
                  (text_equal(s,n,"string") && k == J_STRING) || (text_equal(s,n,"integer") && k == J_NUMBER) ||
                  (text_equal(s,n,"boolean") && (k == J_TRUE || k == J_FALSE)) || (text_equal(s,n,"null") && k == J_NULL);
        if (!ok) return false;
    }
    n = member(s, si, "const");
    if (n != NONE && !scalar_equal(s,n,d,di)) return false;
    n = member(s, si, "enum");
    if (n != NONE) {
        bool found = false;
        for (uint32_t i = s->nodes[n].first; i != NONE; i = s->nodes[i].next) if (scalar_equal(s,i,d,di)) found = true;
        if (!found) return false;
    }
    n = member(s, si, "anyOf"); if (n != NONE && !schema_array_choices(s,n,d,di,depth,false)) return false;
    n = member(s, si, "oneOf"); if (n != NONE && !schema_array_choices(s,n,d,di,depth,true)) return false;
    n = member(s, si, "allOf");
    if (n != NONE) for (uint32_t i=s->nodes[n].first;i!=NONE;i=s->nodes[i].next) if (!schema_match(s,i,d,di,depth+1U)) return false;
    n = member(s, si, "not"); if (n != NONE && schema_match(s,n,d,di,depth+1U)) return false;
    n = member(s, si, "if");
    if (n != NONE) {
        uint32_t branch = member(s,si,schema_match(s,n,d,di,depth+1U)?"then":"else");
        if (branch != NONE && !schema_match(s,branch,d,di,depth+1U)) return false;
    }
    if (d->nodes[di].kind == J_OBJECT) {
        uint32_t properties = member(s,si,"properties"), required = member(s,si,"required");
        if (required != NONE) for (uint32_t k=s->nodes[required].first;k!=NONE;k=s->nodes[k].next)
            if (matching_member(d,di,s,k)==NONE) return false;
        uint32_t extra = member(s,si,"additionalProperties");
        for (uint32_t k=d->nodes[di].first;k!=NONE;) {
            uint32_t val=d->nodes[k].next;
            if (val==NONE) return false;
            uint32_t rule=matching_member(s,properties,d,k);
            if (rule==NONE) { if (extra!=NONE && s->nodes[extra].kind==J_FALSE) return false; }
            else if (!schema_match(s,rule,d,val,depth+1U)) return false;
            k=d->nodes[val].next;
        }
    }
    if (d->nodes[di].kind == J_ARRAY) {
        uint64_t count=0U, limit; uint32_t items=member(s,si,"items"), unique=member(s,si,"uniqueItems");
        for (uint32_t i=d->nodes[di].first;i!=NONE;i=d->nodes[i].next) {
            count++;
            if (items!=NONE && !schema_match(s,items,d,i,depth+1U)) return false;
            if (unique!=NONE && s->nodes[unique].kind==J_TRUE)
                for (uint32_t j=d->nodes[i].next;j!=NONE;j=d->nodes[j].next) if (scalar_equal(d,i,d,j)) return false;
        }
        n=member(s,si,"minItems"); if (n!=NONE && (!unsigned_number(s,n,&limit)||count<limit)) return false;
        n=member(s,si,"maxItems"); if (n!=NONE && (!unsigned_number(s,n,&limit)||count>limit)) return false;
    }
    if (d->nodes[di].kind == J_STRING) {
        object_key str; uint64_t limit; size_t chars=0U;
        if (!decoded_string(d,di,&str)) return false;
        for (size_t i=0U;i<str.length;i++) if ((str.bytes[i]&0xc0U)!=0x80U) chars++;
        n=member(s,si,"minLength"); if (n!=NONE && (!unsigned_number(s,n,&limit)||(uint64_t)chars<limit)) return false;
        n=member(s,si,"maxLength"); if (n!=NONE && (!unsigned_number(s,n,&limit)||(uint64_t)chars>limit)) return false;
        n=member(s,si,"pattern"); if (n!=NONE && !allowed_pattern(s,n,d,di)) return false;
    }
    if (d->nodes[di].kind == J_NUMBER) {
        uint64_t v,limit; if (!unsigned_number(d,di,&v)) return false;
        n=member(s,si,"minimum"); if (n!=NONE && (!unsigned_number(s,n,&limit)||v<limit)) return false;
        n=member(s,si,"maximum"); if (n!=NONE && (!unsigned_number(s,n,&limit)||v>limit)) return false;
    }
    return true;
}

static bool fixture_inventory(const json_tree *d, uint32_t root, size_t *count_out)
{
    uint32_t cases = member(d,root,"cases");
    if (cases == NONE || d->nodes[cases].kind != J_ARRAY) return false;
    uint64_t seen = 0U;
    size_t count = 0U;
    for (uint32_t c=d->nodes[cases].first;c!=NONE;c=d->nodes[c].next) {
        object_key id;
        if (!decoded_string(d,member(d,c,"case_id"),&id) || id.length!=3U || id.bytes[0]!='C' ||
            id.bytes[1]<'0' || id.bytes[1]>'9' || id.bytes[2]<'0' || id.bytes[2]>'9') return false;
        unsigned number=(unsigned)(id.bytes[1]-'0')*10U+(unsigned)(id.bytes[2]-'0');
        if (number<1U || number>53U || (seen & (UINT64_C(1) << (number-1U)))!=0U) return false;
        seen |= UINT64_C(1) << (number-1U);
        count++;
        uint32_t observations=member(d,c,"observations");
        uint32_t transitions=member(d,c,"transition_ids");
        if (observations==NONE || d->nodes[observations].kind!=J_ARRAY ||
            transitions==NONE || d->nodes[transitions].kind!=J_ARRAY) return false;
        uint64_t ordinal=0U;
        for (uint32_t o=d->nodes[observations].first;o!=NONE;o=d->nodes[o].next) {
            uint64_t actual;
            ordinal++;
            if (!unsigned_number(d,member(d,o,"ordinal"),&actual) || actual!=ordinal) return false;
            uint32_t transition=member(d,o,"transition_id");
            bool listed=false;
            if (transition==NONE) return false;
            for (uint32_t t=d->nodes[transitions].first;t!=NONE;t=d->nodes[t].next)
                if (scalar_equal(d,transition,d,t)) listed=true;
            if (!listed) return false;
            uint32_t facts=member(d,o,"facts");
            if (facts==NONE || d->nodes[facts].kind!=J_ARRAY) return false;
            for (uint32_t f=d->nodes[facts].first;f!=NONE;f=d->nodes[f].next) {
                uint32_t name=member(d,f,"name");
                if (name==NONE) return false;
                for (uint32_t g=d->nodes[f].next;g!=NONE;g=d->nodes[g].next)
                    if (scalar_equal(d,name,d,member(d,g,"name"))) return false;
            }
        }
        uint32_t expected=member(d,c,"expected"), first=member(d,expected,"first_unknown_ordinal");
        if (first==NONE) return false;
        if (d->nodes[first].kind!=J_NULL) {
            uint64_t index;
            if (!unsigned_number(d,first,&index) || index<1U || index>ordinal) return false;
        }
    }
    if (count!=53U || seen != ((UINT64_C(1) << 53U)-1U)) return false;
    *count_out=count;
    return true;
}

bool observer_v3_validate(observer_json_input *input, size_t *case_count)
{
    active_root=NONE;
    if (case_count!=NULL) *case_count=0U;
    if (input==NULL || case_count==NULL || !observer_json_finish(input)) return false;
    json_tree schema={ (const unsigned char *)v3_schema, sizeof(v3_schema)-1U, 0U, schema_nodes, 0U, 4096U };
    memcpy(validated_bytes,input->bytes,input->length);
    json_tree doc={ validated_bytes, input->length, 0U, document_nodes, 0U, TREE_CAP };
    uint32_t schema_root, document_root;
    if (!tree_parse(&schema,&schema_root) || schema_root!=0U || !tree_parse(&doc,&document_root) ||
        !schema_match(&schema,schema_root,&doc,document_root,0U) ||
        !fixture_inventory(&doc,document_root,case_count)) {
        input->failed=true;
        *case_count=0U;
        return false;
    }
    active_document=doc;
    active_root=document_root;
    return true;
}

static bool copy_text(const json_tree *tree, uint32_t node, char output[OBSERVER_TEXT_CAP])
{
    object_key value;
    if (!decoded_string(tree,node,&value) || value.length >= OBSERVER_TEXT_CAP) return false;
    /* C-string consumers must never silently truncate an embedded NUL. */
    if (memchr(value.bytes, '\0', value.length)!=NULL) return false;
    memcpy(output,value.bytes,value.length);
    output[value.length]='\0';
    return true;
}

static bool read_boolean(const json_tree *tree, uint32_t node, bool *out)
{
    if (node==NONE) return false;
    if (tree->nodes[node].kind==J_TRUE) { *out=true; return true; }
    if (tree->nodes[node].kind==J_FALSE) { *out=false; return true; }
    return false;
}

static bool read_scalar(const json_tree *tree, uint32_t object, observer_scalar *out)
{
    uint32_t value_node=member(tree,object,"value");
    uint32_t reason_node=member(tree,object,"unavailable_reason");
    if (value_node==NONE || reason_node==NONE) return false;
    memset(out,0,sizeof(*out));
    json_kind kind=tree->nodes[value_node].kind;
    if (kind==J_NULL) {
        out->kind=OBS_VALUE_NULL;
        return copy_text(tree,reason_node,out->unavailable_reason);
    }
    if (tree->nodes[reason_node].kind!=J_NULL) return false;
    if (kind==J_TRUE || kind==J_FALSE) {
        out->kind=OBS_VALUE_BOOL;
        return read_boolean(tree,value_node,&out->boolean);
    }
    if (kind==J_NUMBER) {
        out->kind=OBS_VALUE_INTEGER;
        return unsigned_number(tree,value_node,&out->integer);
    }
    if (kind==J_STRING) {
        out->kind=OBS_VALUE_TEXT;
        return copy_text(tree,value_node,out->text);
    }
    return false;
}

static uint32_t case_by_number(size_t number)
{
    if (active_root==NONE || number<1U || number>53U) return NONE;
    uint32_t cases=member(&active_document,active_root,"cases");
    char id[4]={'C',(char)('0'+number/10U),(char)('0'+number%10U),'\0'};
    if (cases==NONE) return NONE;
    for (uint32_t c=active_document.nodes[cases].first;c!=NONE;c=active_document.nodes[c].next)
        if (text_equal(&active_document,member(&active_document,c,"case_id"),id)) return c;
    return NONE;
}

bool observer_v3_read_observation(size_t case_number, size_t observation_index,
                                  observer_observation *out)
{
    static const char *const names[OBSERVER_BINDINGS]={
        "parent_event_stop_task","event_message_child_task","child_initial_stop_task",
        "exec_entry_task","exec_former_tid_task","pending_entry_task","exit_task",
        "pair_token","parent_wait_task"
    };
    if (out==NULL) return false;
    memset(out,0,sizeof(*out));
    uint32_t c=case_by_number(case_number), observations=member(&active_document,c,"observations");
    if (observations==NONE || active_document.nodes[observations].kind!=J_ARRAY) return false;
    uint32_t observation=active_document.nodes[observations].first;
    for (size_t i=0U;i<observation_index && observation!=NONE;i++) observation=active_document.nodes[observation].next;
    if (observation==NONE) return false;
    uint64_t ordinal;
    if (!unsigned_number(&active_document,member(&active_document,observation,"ordinal"),&ordinal) ||
        ordinal>UINT32_MAX ||
        !copy_text(&active_document,member(&active_document,observation,"transition_id"),out->transition) ||
        !copy_text(&active_document,member(&active_document,observation,"event"),out->event) ||
        !copy_text(&active_document,member(&active_document,observation,"task_token"),out->task)) return false;
    out->ordinal=(uint32_t)ordinal;
    uint32_t facts=member(&active_document,observation,"facts");
    if (facts==NONE) return false;
    for (uint32_t f=active_document.nodes[facts].first;f!=NONE;f=active_document.nodes[f].next) {
        if (out->fact_count>=OBSERVER_MAX_FACTS ||
            !copy_text(&active_document,member(&active_document,f,"name"),out->facts[out->fact_count].name) ||
            !read_scalar(&active_document,f,&out->facts[out->fact_count].value)) return false;
        out->fact_count++;
    }
    uint32_t bindings=member(&active_document,observation,"bindings");
    for (size_t i=0U;i<OBSERVER_BINDINGS;i++)
        if (!read_scalar(&active_document,member(&active_document,bindings,names[i]),&out->bindings[i])) return false;
    uint32_t attempt=member(&active_document,observation,"limit_attempt");
    if (attempt!=NONE) {
        uint32_t baseline=member(&active_document,attempt,"baseline");
        out->has_limit_attempt=true;
        if (!copy_text(&active_document,member(&active_document,attempt,"kind"),out->limit_kind) ||
            !unsigned_number(&active_document,member(&active_document,attempt,"prior_value"),&out->prior_value) ||
            !unsigned_number(&active_document,member(&active_document,attempt,"attempted_value"),&out->attempted_value) ||
            !unsigned_number(&active_document,member(&active_document,baseline,"live_tasks"),&out->baseline_tasks) ||
            !unsigned_number(&active_document,member(&active_document,baseline,"committed_records"),&out->baseline_records) ||
            !unsigned_number(&active_document,member(&active_document,baseline,"serialized_trace_bytes"),&out->baseline_trace_bytes) ||
            !read_boolean(&active_document,member(&active_document,attempt,"guard_checked_before_reservation"),&out->guard_before_reservation) ||
            !read_boolean(&active_document,member(&active_document,attempt,"reservation_performed"),&out->reservation_performed) ||
            !read_boolean(&active_document,member(&active_document,attempt,"commit_performed"),&out->commit_performed)) return false;
        uint32_t candidate=member(&active_document,attempt,"candidate_task");
        if (candidate!=NONE && !copy_text(&active_document,candidate,out->candidate_task)) return false;
    }
    return true;
}

bool observer_v3_read_initial(size_t case_number, observer_initial_state *out)
{
    if (out==NULL) return false;
    memset(out,0,sizeof(*out));
    uint32_t c=case_by_number(case_number), initial=member(&active_document,c,"initial_state");
    uint32_t registry=member(&active_document,initial,"registered_tasks");
    uint32_t assumptions=member(&active_document,c,"assumptions");
    if (registry==NONE || assumptions==NONE) return false;
    for (uint32_t t=active_document.nodes[registry].first;t!=NONE;t=active_document.nodes[t].next) {
        if (out->registered_count>=OBSERVER_MAX_TASKS ||
            !copy_text(&active_document,t,out->registered_tasks[out->registered_count])) return false;
        out->registered_count++;
    }
    for (uint32_t a=active_document.nodes[assumptions].first;a!=NONE;a=active_document.nodes[a].next) {
        if (out->assumption_count>=OBSERVER_MAX_ASSUMPTIONS ||
            !copy_text(&active_document,a,out->assumptions[out->assumption_count])) return false;
        out->assumption_count++;
    }
    if (!read_scalar(&active_document,member(&active_document,initial,"pending_entry_task"),&out->pending_entry) ||
        !read_scalar(&active_document,member(&active_document,initial,"pending_pair_token"),&out->pending_pair)) return false;
    uint32_t n=member(&active_document,initial,"purported_exec_entry_task");
    if (n!=NONE && !read_scalar(&active_document,n,&out->purported_exec_entry)) return false;
    n=member(&active_document,initial,"exec_sibling_task");
    if (n!=NONE && !read_scalar(&active_document,n,&out->exec_sibling)) return false;
    n=member(&active_document,initial,"purported_exec_event_pending");
    out->has_purported_exec_pending=(n!=NONE);
    if (n!=NONE && !read_boolean(&active_document,n,&out->purported_exec_pending)) return false;
    n=member(&active_document,initial,"exec_sibling_same_thread_group");
    out->has_sibling_group=(n!=NONE);
    if (n!=NONE && !read_boolean(&active_document,n,&out->sibling_same_thread_group)) return false;
    n=member(&active_document,initial,"registry_members_stopped");
    out->has_stopped_registry=(n!=NONE);
    if (n!=NONE && !read_boolean(&active_document,n,&out->registry_members_stopped)) return false;
    n=member(&active_document,initial,"pending_entry_conditions");
    out->has_pending_conditions=(n!=NONE);
    if (n!=NONE &&
        (!read_boolean(&active_document,member(&active_document,n,"siblings_stopped"),&out->siblings_stopped) ||
         !read_boolean(&active_document,member(&active_document,n,"path_held"),&out->path_held) ||
         !read_boolean(&active_document,member(&active_document,n,"dirfd_held"),&out->dirfd_held) ||
         !read_boolean(&active_document,member(&active_document,n,"nofollow_chain_held"),&out->nofollow_chain_held) ||
         !read_boolean(&active_document,member(&active_document,n,"custody_held"),&out->custody_held) ||
         !read_boolean(&active_document,member(&active_document,n,"root_cwd_namespace_bound"),&out->root_cwd_namespace_bound))) return false;
    return true;
}

bool observer_v3_case_length(size_t case_number, size_t *length)
{
    if (length==NULL) return false;
    *length=0U;
    uint32_t c=case_by_number(case_number), list=member(&active_document,c,"observations");
    if (list==NONE || active_document.nodes[list].kind!=J_ARRAY) return false;
    for (uint32_t i=active_document.nodes[list].first;i!=NONE;i=active_document.nodes[i].next) (*length)++;
    return true;
}

bool observer_v3_read_oracle(size_t case_number, observer_oracle *out)
{
    if (out==NULL) return false;
    memset(out,0,sizeof(*out));
    uint32_t c=case_by_number(case_number), expected=member(&active_document,c,"expected");
    uint32_t ordinal=member(&active_document,expected,"first_unknown_ordinal");
    if (expected==NONE || ordinal==NONE ||
        !copy_text(&active_document,member(&active_document,expected,"classification"),out->classification) ||
        !copy_text(&active_document,member(&active_document,expected,"reason_code"),out->reason)) return false;
    if (active_document.nodes[ordinal].kind!=J_NULL) {
        uint64_t number;
        if (!unsigned_number(&active_document,ordinal,&number) || number>UINT32_MAX) return false;
        out->has_ordinal=true;
        out->ordinal=(uint32_t)number;
    }
    return true;
}

bool observer_v3_read_expected_decision(size_t case_number, size_t observation_index,
                                        char action[OBSERVER_TEXT_CAP], char next[OBSERVER_TEXT_CAP])
{
    if (action==NULL || next==NULL) return false;
    uint32_t c=case_by_number(case_number), list=member(&active_document,c,"observations");
    if (list==NONE || active_document.nodes[list].kind!=J_ARRAY) return false;
    uint32_t o=active_document.nodes[list].first;
    for (size_t i=0U;i<observation_index && o!=NONE;i++) o=active_document.nodes[o].next;
    return o!=NONE && copy_text(&active_document,member(&active_document,o,"proposed_action"),action) &&
           copy_text(&active_document,member(&active_document,o,"required_next_stop"),next);
}

bool observer_path_valid(const unsigned char *bytes, size_t length, bool allow_explicit_empty)
{
    if (bytes==NULL || (length==0U && !allow_explicit_empty) || length>OBSERVER_MAX_PATH_BYTES) return false;
    parser p={bytes,length,0U,0U,0U};
    while (p.cursor<p.length) {
        uint32_t cp;
        if (!utf8_codepoint(&p,&cp) || cp==0U) return false;
    }
    return true;
}
