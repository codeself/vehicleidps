#include "suricata-common.h"
#include "debug.h"
#include "decode.h"
#include "threads.h"
#include "detect-doip.h"
#include "app-layer-doip.h"
#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-dsize.h"
#include "util-byte.h"

//0-65535
#define PARSE_REGEX "/^([0-9]|[1-9]\\d|[1-9]\\d{2}|[1-9]\\d{3}|[1-5]\\d{4}|6[0-4]\\d{3}|65[0-4]\\d{2}|655[0-2]\\d|6553[0-5])$/"
static DetectParseRegex parse_regex;

static int doip_payload_type = 0;


/**
 *  doip payload size:[<>]<0-65535>[<><0-65535>];
 */
#define PARSE_REGEX_DOIP_PAYLOD_SIZE "^\\s*(<|>|=)?\\s*([0-9]{1,5})\\s*(?:(<>)\\s*([0-9]{1,5}))?\\s*$"
static DetectParseRegex parse_regex_payload_size;

#if 0
static int DetectDoipMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    DoipState *doip_state = (DoipState *)state;
    DoipPdu *sig_pdu = (DoipPdu *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;

    if (*(uint16_t *)(doip_state->pdu.payload_type)
        == *(uint16_t *)(sig_pdu->payload_type))
        return 1;

    return 0;
}
#endif

static DoipPdu *DetectDoipPduParse(const char *rawstr)
{
    SCEnter();
    long int ret = 0;
    char *str1 = NULL;

    if (NULL == rawstr) {
        SCReturnPtr(NULL, "DetectDoipPduParse");
    }

    //check 0x prefix
    if (strlen(rawstr) < 2)
        SCReturnPtr(NULL, "DetectDoipPduParse");

    if (rawstr[0] != '0' || rawstr[1] != 'x')
        SCReturnPtr(NULL, "DetectDoipPduParse");

    DoipPdu *de = SCMalloc(sizeof(DoipPdu));
    if (unlikely(de == NULL))
        goto error;
    memset(de, 0, sizeof(DoipPdu));

    ret = strtol(rawstr, &str1, 16);
    if (ret < 0 || ret > 65535)
        goto error;

    *(uint16_t *)de->payload_type = (uint16_t)ret;

    return de;

error:
    if (de) {
        SCFree(de);
    }
    SCReturnPtr(NULL, "DetectDoipPduParse");
}

static void DetectDoipFree(DetectEngineCtx *de_ctx, void *ptr)
{
    DoipPdu *doip = (DoipPdu *)ptr;

    if (doip)
        SCFree(doip);
}

static int DetectDoipSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_DOIP) != 0)
        return -1;

    DoipPdu *sig_pdu = DetectDoipPduParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectDoipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_DOIP_PAYLOAD_TYPE;
    sm->ctx = (void *)sig_pdu;

    //SigMatchAppendSMToList(s, sm, doip_payload_type);
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;

    return 0;
}

static int DetectDoipPacketMatch(DetectEngineThreadCtx *det_ctx, Packet *p,
        const Signature *s, const SigMatchCtx *ctx)
{
    DoipPdu *sig_pdu = (DoipPdu *)(ctx);
    DoipPdu *pkt_payload = (DoipPdu *)(p->payload);

    if (NULL == ctx || NULL == p || NULL == p->payload || 0 == p->payload_len)
        return 0;

    if (htons(*(uint16_t *)((void *)(pkt_payload->payload_type)))
        == *(uint16_t *)((void *)(sig_pdu->payload_type)))
        return 1;

    return 0;
}

static int DetectEngineInspectDoipClientIdsGeneric(ThreadVars *tv,
        DetectEngineCtx *de_ctx, DetectEngineThreadCtx *det_ctx,
        const Signature *s, const SigMatchData *smd,
        Flow *f, uint8_t flags, void *alstate,
        void *txv, uint64_t tx_id)
{
    return DetectEngineInspectGenericList(tv, de_ctx, det_ctx, s, smd,
                                          f, flags, alstate, txv, tx_id);
}

static void DetectDoipPayloadLenFree(DetectEngineCtx *de_ctx, void *ptr)
{
    if (ptr)
        SCFree(ptr);
}

static int DetectDoipPacketMatchPayloadLen(DetectEngineThreadCtx *det_ctx, Packet *p,
        const Signature *s, const SigMatchCtx *ctx)
{
    DetectDoipRangeData *sig_pdu = (DetectDoipRangeData *)(ctx);
    DoipPdu *pkt_payload = (DoipPdu *)(p->payload);

    if (NULL == ctx || NULL == p || NULL == p->payload || 0 == p->payload_len)
        return 0;

    if (DETECTDSIZE_LT == sig_pdu->mode) {
        if (ntohl(*(uint32_t *)((void *)(pkt_payload->payload_len)))
            < sig_pdu->dsize)
            return 1;
    } else if (DETECTDSIZE_GT == sig_pdu->mode) {
        if (ntohl(*(uint32_t *)((void *)(pkt_payload->payload_len)))
            > sig_pdu->dsize)
            return 1;
    } else if (DETECTDSIZE_EQ == sig_pdu->mode) {
        if (ntohl(*(uint32_t *)((void *)(pkt_payload->payload_len)))
            == sig_pdu->dsize)
            return 1;
    } else if (DETECTDSIZE_RA == sig_pdu->mode) {
        uint32_t pkt_value = ntohl(*(uint32_t *)((void *)(pkt_payload->payload_len)));
        if ((pkt_value > sig_pdu->dsize)
            && (pkt_value < sig_pdu->dsize2))
            return 1;
    } else {
        return 0;
    }

    return 0;
}

static DetectDoipRangeData *DetectDoipPloadLenParse (const char *rawstr)
{
    DetectDoipRangeData *dd = NULL;
    int ret = 0, res = 0;
    int ov[MAX_SUBSTRINGS];
    char mode[2] = "";
    char value1[6] = "";
    char value2[6] = "";
    char range[3] = "";

    ret = DetectParsePcreExec(&parse_regex_payload_size, rawstr, 0, 0, ov, MAX_SUBSTRINGS);
    if (ret < 3 || ret > 5) {
        SCLogError(SC_ERR_PCRE_MATCH,"doip payload len Parse error %s", rawstr);
        goto error;
    }

    res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 1, mode, sizeof(mode));
    if (res < 0) {
        SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"doip payload len pcre_copy_substring failed");
        goto error;
    }
    SCLogDebug("mode \"%s\"", mode);

    res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 2, value1, sizeof(value1));
    if (res < 0) {
        SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"doip payload len pcre_copy_substring failed");
        goto error;
    }
    SCLogDebug("value1 \"%s\"", value1);

    if (ret > 3) {
        res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 3, range, sizeof(range));
        if (res < 0) {
            SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"doip payload len pcre_copy_substring failed");
            goto error;
        }
        SCLogDebug("doip payload len range \"%s\"", range);

        if (ret > 4) {
            res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 4, value2, sizeof(value2));
            if (res < 0) {
                SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"doip payload len pcre_copy_substring failed");
                goto error;
            }
            SCLogDebug("doip payload len value2 \"%s\"", value2);
        }
    }

    dd = SCMalloc(sizeof(DetectDsizeData));
    if (unlikely(dd == NULL))
        goto error;
    dd->dsize = 0;
    dd->dsize2 = 0;
    dd->mode = DETECTDSIZE_EQ; // default

    if (strlen(mode) > 0) {
        if (mode[0] == '<')
            dd->mode = DETECTDSIZE_LT;
        else if (mode[0] == '>')
            dd->mode = DETECTDSIZE_GT;
        else
            dd->mode = DETECTDSIZE_EQ;
    }

    if (strcmp("<>", range) == 0) {
        if (strlen(mode) != 0) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"doip payload len Range specified but mode also set");
            goto error;
        }
        dd->mode = DETECTDSIZE_RA;
    }

    /** set the first dsize value */
    if (StringParseUint16(&dd->dsize,10,strlen(value1),value1) <= 0) {
        SCLogError(SC_ERR_INVALID_ARGUMENT, "doip payload len Invalid size value1:\"%s\"", value1);
        goto error;
    }

    /** set the second dsize value if specified */
    if (strlen(value2) > 0) {
        if (dd->mode != DETECTDSIZE_RA) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"doip payload len Multiple dsize values specified but mode is not range");
            goto error;
        }

        if (StringParseUint16(&dd->dsize2,10,strlen(value2),value2) <= 0) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"doip payload len Invalid size value2:\"%s\"",value2);
            goto error;
        }

        if (dd->dsize2 <= dd->dsize) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"doip payload len dsize2:%"PRIu16" <= dsize:%"PRIu16"",dd->dsize2,dd->dsize);
            goto error;
        }
    }

    SCLogDebug("doip payload len dsize parsed successfully dsize: %"PRIu16" dsize2: %"PRIu16"",dd->dsize,dd->dsize2);
    return dd;

error:
    if (dd)
        SCFree(dd);
    return NULL;
}

static int DetectDoipPayloadLenSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_DOIP) != 0)
        return -1;

    DetectDoipRangeData *sig_pdu = DetectDoipPloadLenParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        SCFree(sig_pdu);
        return -1;
    }
    sm->type = (uint8_t)DETECT_DOIP_PAYLOAD_LEN;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;

    return 0;
}

static int DetectDoipVerCheck(uint8_t ver)
{
    if ((0x02 == ver)
        || (0x00 == ver)
        || (0x01 == ver)
        || (0x03 == ver)
        || (0xff) == ver)
        return 0;

    return 1;
}

static int DetectDoipPacketMatchVer(DetectEngineThreadCtx *det_ctx, Packet *p,
        const Signature *s, const SigMatchCtx *ctx)
{
    DetectDoipVer *sig_pdu = (DetectDoipVer *)(ctx);
    DoipPdu *pkt_payload = (DoipPdu *)(p->payload);
	uint8_t inver_proto_ver = 0;

    if (NULL == ctx || NULL == p || NULL == p->payload || 0 == p->payload_len)
        return 0;

    if (0 == sig_pdu->enable)
        return 0;

    if (DetectDoipVerCheck(pkt_payload->protocol_ver))
        return 1;
   
	inver_proto_ver = (uint8_t)(pkt_payload->protocol_ver ^ 0xff); 
    if (pkt_payload->inverse_protocol_ver != inver_proto_ver)
        return 1;

    return 0;
}

static int DetectDoipVerSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_DOIP) != 0)
        return -1;

    DetectDoipVer *sig_pdu = SCMalloc(sizeof(DetectDoipVer));
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        SCFree(sig_pdu);
        return -1;
    }

    memset(sig_pdu, 0, sizeof(DetectDoipVer));
    sig_pdu->enable = 1;

    sm->type = DETECT_DOIP_PRO_VER;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;

    return 0;
}

static void DetectDoipVerFree(DetectEngineCtx *de_ctx, void *ptr)
{
    if (ptr)
        SCFree(ptr);
}

static void DetectDoipVersionReg(void)
{
    sigmatch_table[DETECT_DOIP_PRO_VER].name = "doip.ver.check";
    sigmatch_table[DETECT_DOIP_PRO_VER].desc = "check doip version";
    sigmatch_table[DETECT_DOIP_PRO_VER].url = "vs";
    //sigmatch_table[DETECT_DOIP_PRO_VER].AppLayerTxMatch = DetectDoipMatch;
    sigmatch_table[DETECT_DOIP_PRO_VER].Match = DetectDoipPacketMatchVer;
    sigmatch_table[DETECT_DOIP_PRO_VER].Setup = DetectDoipVerSetup;
    sigmatch_table[DETECT_DOIP_PRO_VER].Free = DetectDoipVerFree;
    sigmatch_table[DETECT_DOIP_PRO_VER].flags |= SIGMATCH_NOOPT;

    DetectAppLayerInspectEngineRegister("doip.ver.check",
            ALPROTO_DOIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectDoipClientIdsGeneric);

}

static void DetectDoipPayloadLenReg(void)
{
    sigmatch_table[DETECT_DOIP_PAYLOAD_LEN].name = "doip.payload.len";
    sigmatch_table[DETECT_DOIP_PAYLOAD_LEN].desc = "doip payload len check";
    sigmatch_table[DETECT_DOIP_PAYLOAD_LEN].url = "vs";
    //sigmatch_table[DETECT_DOIP_PAYLOAD_LEN].AppLayerTxMatch = DetectDoipMatch;
    sigmatch_table[DETECT_DOIP_PAYLOAD_LEN].Match = DetectDoipPacketMatchPayloadLen;
    sigmatch_table[DETECT_DOIP_PAYLOAD_LEN].Setup = DetectDoipPayloadLenSetup;
    sigmatch_table[DETECT_DOIP_PAYLOAD_LEN].Free = DetectDoipPayloadLenFree;
    
    /* set up the PCRE for sig-rule keyword parsing */
    DetectSetupParseRegexes(PARSE_REGEX_DOIP_PAYLOD_SIZE, &parse_regex_payload_size);

    DetectAppLayerInspectEngineRegister("doip.payload.len",
            ALPROTO_DOIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectDoipClientIdsGeneric);

}

void DetectDoipRegister(void)
{
    sigmatch_table[DETECT_DOIP_PAYLOAD_TYPE].name = "doip.payload.type";
    sigmatch_table[DETECT_DOIP_PAYLOAD_TYPE].desc = "match doip payload type";
    sigmatch_table[DETECT_DOIP_PAYLOAD_TYPE].url = "vs";
    //sigmatch_table[DETECT_DOIP_PAYLOAD_TYPE].AppLayerTxMatch = DetectDoipMatch;
    sigmatch_table[DETECT_DOIP_PAYLOAD_TYPE].Match = DetectDoipPacketMatch;
    sigmatch_table[DETECT_DOIP_PAYLOAD_TYPE].Setup = DetectDoipSetup;
    sigmatch_table[DETECT_DOIP_PAYLOAD_TYPE].Free = DetectDoipFree;
    
    /* set up the PCRE for sig-rule keyword parsing */
    DetectSetupParseRegexes(PARSE_REGEX, &parse_regex);

    DetectAppLayerInspectEngineRegister("doip.payload.type",
            ALPROTO_DOIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectDoipClientIdsGeneric);

    doip_payload_type = DetectBufferTypeGetByName("doip.payload.type");

    DetectDoipPayloadLenReg();
    DetectDoipVersionReg();
}
