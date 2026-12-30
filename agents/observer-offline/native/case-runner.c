#include "observer.h"

#include <stdio.h>
#include <string.h>

static observer_json_input input;
static observer_observation observation;
static observer_initial_state initial;
static char actions[524288U];
static observer_decision decisions[4096U];

static bool append_action(size_t *used, const observer_decision *decision)
{
    int written=snprintf(actions+*used,sizeof(actions)-*used,"%s{\"action\":\"%s\",\"next_stop\":\"%s\",\"synthetic_target_mask\":%u}",
                         *used==0U?"":",",decision->action,decision->next_stop,(unsigned)decision->synthetic_target_mask);
    if (written<0 || (size_t)written>=sizeof(actions)-*used) return false;
    *used+=(size_t)written;
    return true;
}

int main(int argc, char **argv)
{
    if (argc!=2) { (void)fprintf(stderr,"usage: observer-case-runner <v3-cases.json>\n"); return 2; }
    FILE *file=fopen(argv[1],"rb");
    if (file==NULL) { (void)fprintf(stderr,"cannot open fixture\n"); return 2; }
    observer_json_init(&input);
    unsigned char buffer[4096]; size_t length;
    while ((length=fread(buffer,1U,sizeof(buffer),file))!=0U)
        if (!observer_json_feed(&input,buffer,length)) break;
    bool read_ok=ferror(file)==0;
    if (fclose(file)!=0) read_ok=false;
    size_t count=0U;
    if (!read_ok || !observer_v3_validate(&input,&count) || count!=53U) {
        (void)fprintf(stderr,"fixture intake rejected\n"); return 2;
    }
    bool all_match=true;
    for (size_t case_number=1U;case_number<=count;case_number++) {
        observer_state state; observer_oracle oracle; size_t observations=0U,used=0U;
        bool decisions_match=true;
        actions[0]='\0';
        if (!observer_v3_read_initial(case_number,&initial) || !observer_state_init(&state,&initial) ||
            !observer_v3_case_length(case_number,&observations) || observations>4096U) { (void)fprintf(stderr,"case input unavailable\n"); return 2; }
        for (size_t i=0U;i<observations;i++) {
            if (!observer_v3_read_observation(case_number,i,&observation) || !observer_step(&state,&observation,&decisions[i]) ||
                !append_action(&used,&decisions[i])) { (void)fprintf(stderr,"observation processing failed\n"); return 2; }
        }
        if (!observer_finish_fragment(&state)) { (void)fprintf(stderr,"fragment finalization failed\n"); return 2; }
        /* No expected result or proposed action is read until after EOF. */
        for (size_t i=0U;i<observations;i++) {
            char expected_action[OBSERVER_TEXT_CAP], expected_next[OBSERVER_TEXT_CAP];
            if (!observer_v3_read_expected_decision(case_number,i,expected_action,expected_next)) return 2;
            if (strcmp(expected_action,decisions[i].action)!=0 || strcmp(expected_next,decisions[i].next_stop)!=0) decisions_match=false;
        }
        /* Oracle is loaded only after processing the complete fragment. */
        if (!observer_v3_read_oracle(case_number,&oracle)) return 2;
        const char *classification=state.result.unknown?"UNKNOWN":"ACCOUNTED_FRAGMENT";
        const char *reason=state.result.unknown?state.result.first_reason:"ACCOUNTED_SYNTHETIC_FRAGMENT";
        bool match=decisions_match && strcmp(classification,oracle.classification)==0 && strcmp(reason,oracle.reason)==0 &&
                   (state.result.unknown ? oracle.has_ordinal && state.result.first_ordinal==oracle.ordinal : !oracle.has_ordinal);
        if (!match) all_match=false;
        if (state.result.unknown) {
            if (printf("{\"case_id\":\"C%02zu\",\"classification\":\"%s\",\"reason\":\"%s\",\"first_unknown_ordinal\":%u,\"actions\":[%s],\"oracle_match\":%s}\n",case_number,classification,reason,state.result.first_ordinal,actions,match?"true":"false")<0) return 2;
        } else if (printf("{\"case_id\":\"C%02zu\",\"classification\":\"%s\",\"reason\":\"%s\",\"first_unknown_ordinal\":null,\"actions\":[%s],\"oracle_match\":%s}\n",case_number,classification,reason,actions,match?"true":"false")<0) return 2;
    }
    if (fflush(stdout)!=0) return 2;
    return all_match?0:1;
}
