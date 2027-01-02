import {frozen} from './readback.mjs';

const exact=value=>({exact:value});
export const PROVIDER_SCHEMA=frozen({version:exact(2),role:{oneOf:['uploader','verifier','observer']},endpoint:'text',bucket:'text',key:'text',region:'text',addressing:exact('path'),providerRef:'digest',transportRef:'digest',principalDigest:'digest',custodyDigest:'digest',caDigest:'digest',creationEvidenceDigest:'digest',clockEvidenceDigest:'digest',expectedBytes:'integer',expectedSha256:'digest',memoryBytes:'integer',issuedMonotonicMs:'integer',originalDeadlineMonotonicMs:'integer',bootDigest:'digest',validUntilEpochMs:'integer'});
