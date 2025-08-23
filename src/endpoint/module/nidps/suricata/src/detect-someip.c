#include "suricata-common.h"
#include "debug.h"
#include "decode.h"
#include "threads.h"
#include "detect-someip.h"
#include "app-layer-someip.h"
#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-dsize.h"
#include "util-byte.h"

//0-65535
#define PARSE_REGEX "/^([0-9]|[1-9]\\d|[1-9]\\d{2}|[1-9]\\d{3}|[1-5]\\d{4}|6[0-4]\\d{3}|65[0-4]\\d{2}|655[0-2]\\d|6553[0-5])$/"
static DetectParseRegex parse_regex;

/**
 *  someip range :[<>]<0-65535>[<><0-65535>];
 */
#define PARSE_REGEX_SOMEIP_RANGE    "^\\s*(<|>|=)?\\s*([0-9]{1,5})\\s*(?:(<>)\\s*([0-9]{1,5}))?\\s*$"
static DetectParseRegex parse_regex_range_size;

static int someip_client_id = 0;
static int someip_service_id = 0;
static int someip_method_id = 0;
static int someip_payload_len = 0;
static int someip_session_id = 0;
static int someip_protocol_ver = 0;
static int someip_interface_ver = 0;
static int someip_message_type = 0;

#define SOMEIP_SIG_MATCH    1
#define SOMEIP_SIG_NOMATCH  0   

static uint8_t DetectSomeipRangeMatchComm(uint16_t target, DetectDsizeData *sig)
{
    if (NULL == sig)
        return SOMEIP_SIG_NOMATCH;

    if (DETECTDSIZE_LT == sig->mode) {
        if (target < sig->dsize)
            return SOMEIP_SIG_MATCH;

    } else if (DETECTDSIZE_GT == sig->mode) {
        if (target > sig->dsize)
            return SOMEIP_SIG_MATCH;

    } else if (DETECTDSIZE_EQ == sig->mode) {
        if (target == sig->dsize)
            return SOMEIP_SIG_MATCH;

    } else if (DETECTDSIZE_RA == sig->mode) {
        if ((target > sig->dsize)
            && (target < sig->dsize2))
            return SOMEIP_SIG_MATCH;

    } else {
        return SOMEIP_SIG_NOMATCH;
    }

    return SOMEIP_SIG_NOMATCH;
}

static DetectDsizeData *DetectSomeipRangeParse (const char *rawstr)
{
    DetectDsizeData *dd = NULL;
    int ret = 0, res = 0;
    int ov[MAX_SUBSTRINGS];
    char mode[2] = "";
    char value1[6] = "";
    char value2[6] = "";
    char range[3] = "";

    ret = DetectParsePcreExec(&parse_regex_range_size, rawstr, 0, 0, ov, MAX_SUBSTRINGS);
    if (ret < 3 || ret > 5) {
        SCLogError(SC_ERR_PCRE_MATCH,"someip range Parse error %s", rawstr);
        goto error;
    }

    res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 1, mode, sizeof(mode));
    if (res < 0) {
        SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"someip range  pcre_copy_substring failed");
        goto error;
    }
    SCLogDebug("mode \"%s\"", mode);

    res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 2, value1, sizeof(value1));
    if (res < 0) {
        SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"someip range pcre_copy_substring failed");
        goto error;
    }
    SCLogDebug("value1 \"%s\"", value1);

    if (ret > 3) {
        res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 3, range, sizeof(range));
        if (res < 0) {
            SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"someip range pcre_copy_substring failed");
            goto error;
        }
        SCLogDebug("someip range \"%s\"", range);

        if (ret > 4) {
            res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 4, value2, sizeof(value2));
            if (res < 0) {
                SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"someip range pcre_copy_substring failed");
                goto error;
            }
            SCLogDebug("someip range value2 \"%s\"", value2);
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
            SCLogError(SC_ERR_INVALID_ARGUMENT,"someip Range specified but mode also set");
            goto error;
        }
        dd->mode = DETECTDSIZE_RA;
    }

    /** set the first dsize value */
    if (StringParseUint16(&dd->dsize,10,strlen(value1),value1) <= 0) {
        SCLogError(SC_ERR_INVALID_ARGUMENT, "soip range Invalid size value1:\"%s\"", value1);
        goto error;
    }

    /** set the second dsize value if specified */
    if (strlen(value2) > 0) {
        if (dd->mode != DETECTDSIZE_RA) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"someip range Multiple dsize values specified but mode is not range");
            goto error;
        }

        if (StringParseUint16(&dd->dsize2,10,strlen(value2),value2) <= 0) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"someip range Invalid size value2:\"%s\"",value2);
            goto error;
        }

        if (dd->dsize2 <= dd->dsize) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"someip range dsize2:%"PRIu16" <= dsize:%"PRIu16"",dd->dsize2,dd->dsize);
            goto error;
        }
    }

    SCLogDebug("someip range dsize parsed successfully dsize: %"PRIu16" dsize2: %"PRIu16"",dd->dsize,dd->dsize2);
    return dd;

error:
    if (dd)
        SCFree(dd);
    return NULL;
}

#if 1
static int DetectSomeipMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    SomeipPdu *sig_pdu = (SomeipPdu *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;
    
    if (*(uint16_t *)(someip_state->pdu.client_id)
        == *(uint16_t *)(sig_pdu->client_id))
        return 1;

    return 0;
}
#endif

#if 0
static int DetectSomeipPacketMatch(DetectEngineThreadCtx *det_ctx, Packet *p,
        const Signature *s, const SigMatchCtx *ctx)
{
    SomeipPdu *sig_pdu = (SomeipPdu *)(ctx);
    SomeipPdu *pkt_payload = (SomeipPdu *)(p->payload);

    if (NULL == ctx || NULL == p || NULL == p->payload || 0 == p->payload_len)
        return 0;

    if (htons(*(uint16_t *)(pkt_payload->client_id))
        == *(uint16_t *)(sig_pdu->client_id))
        return 1;

    return 0;
}
#endif

static SomeipPdu *DetectSomeipPduParse(const char *rawstr)
{
    SCEnter();
    
    if (NULL == rawstr) {
        SCReturnPtr(NULL, "DetectSomeipPduParse");
    }

    SomeipPdu *de = SCMalloc(sizeof(SomeipPdu));
    if (unlikely(de == NULL))
        goto error;
    memset(de, 0, sizeof(SomeipPdu));

    *(uint16_t *)de->client_id = atoi(rawstr);

    return de;

error:
    if (de) {
        SCFree(de);
    }
    SCReturnPtr(NULL, "DetectSomeipPduParse");
}

static void DetectSomeipFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    SomeipPdu *sig_pdu = DetectSomeipPduParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_CLIENT_ID;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_client_id);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

static int DetectEngineInspectSomeipClientIdsGeneric(ThreadVars *tv,
        DetectEngineCtx *de_ctx, DetectEngineThreadCtx *det_ctx,
        const Signature *s, const SigMatchData *smd,
        Flow *f, uint8_t flags, void *alstate,
        void *txv, uint64_t tx_id)
{
    return DetectEngineInspectGenericList(tv, de_ctx, det_ctx, s, smd,
                                          f, flags, alstate, txv, tx_id);
}

//DETECT_SOMEIP_SERVICE_ID
static int DetectSomeipServiceIdMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    DetectDsizeData *sig_pdu = (DetectDsizeData *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;

    if (DetectSomeipRangeMatchComm(*((uint16_t *)(someip_state->pdu.service_id)), sig_pdu))
        return SOMEIP_SIG_MATCH;

    return SOMEIP_SIG_NOMATCH;
}

static void DetectSomeipServiceIdFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipServiceIdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    DetectDsizeData *sig_pdu = DetectSomeipRangeParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_SERVICE_ID;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_service_id);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

//DETECT_SOMEIP_METHOD_ID
static int DetectSomeipMethodIdMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    DetectDsizeData *sig_pdu = (DetectDsizeData *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;

    if (DetectSomeipRangeMatchComm(*((uint16_t *)(someip_state->pdu.method_id)), sig_pdu))
        return SOMEIP_SIG_MATCH;

    return SOMEIP_SIG_NOMATCH;
}

static void DetectSomeipMethodIdFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipMethodIdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    DetectDsizeData *sig_pdu = DetectSomeipRangeParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_METHOD_ID;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_method_id);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

//DETECT_SOMEIP_PAYLOAD_LEN
static int DetectSomeipPayloadLenMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    DetectDsizeData *sig_pdu = (DetectDsizeData *)ctx;
    uint32_t pl = 0;

    if (NULL == state || NULL == ctx)
        return 0;
    
    pl = *((uint32_t *)(someip_state->pdu.payload_len));
    if (pl >= 0xffff || DetectSomeipRangeMatchComm((uint16_t)pl, sig_pdu))
        return SOMEIP_SIG_MATCH;

    return SOMEIP_SIG_NOMATCH;
}

static void DetectSomeipPayloadLenFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipPayloadLenSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    DetectDsizeData *sig_pdu = DetectSomeipRangeParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_PAYLOAD_LEN;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_payload_len);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

//DETECT_SOMEIP_SESSION_ID
static int DetectSomeipSessionIdMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    DetectDsizeData *sig_pdu = (DetectDsizeData *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;
    
    if (DetectSomeipRangeMatchComm(*((uint16_t *)(someip_state->pdu.session_id)), sig_pdu))
        return SOMEIP_SIG_MATCH;

    return SOMEIP_SIG_NOMATCH;
}

static void DetectSomeipSessionIdFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipSessionIdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    DetectDsizeData *sig_pdu = DetectSomeipRangeParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_SESSION_ID;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_session_id);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

//DETECT_SOMEIP_PROTOCOL_VER
static int DetectSomeipProtocolVerMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    DetectDsizeData *sig_pdu = (DetectDsizeData *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;
 
    if (DetectSomeipRangeMatchComm(someip_state->pdu.protocol_ver, sig_pdu))
        return SOMEIP_SIG_MATCH;

    return SOMEIP_SIG_NOMATCH;
}

static void DetectSomeipProtocolVerFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipProtocolVerSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    DetectDsizeData *sig_pdu = DetectSomeipRangeParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_PROTOCOL_VER;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_protocol_ver);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

//DETECT_SOMEIP_INTERFACE_VER
static int DetectSomeipInterfaceVerMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    DetectDsizeData *sig_pdu = (DetectDsizeData *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;
 
    if (DetectSomeipRangeMatchComm(someip_state->pdu.interface_ver, sig_pdu))
        return SOMEIP_SIG_MATCH;

    return SOMEIP_SIG_NOMATCH;
}

static void DetectSomeipInterfaceVerFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipInterfaceVerSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    DetectDsizeData *sig_pdu = DetectSomeipRangeParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_INTERFACE_VER;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_interface_ver);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

//DETECT_SOMEIP_MESSAGE_TYPE
static int DetectSomeipMessageTypeMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    SomeipState *someip_state = (SomeipState *)state;
    DetectDsizeData *sig_pdu = (DetectDsizeData *)ctx;

    if (NULL == state || NULL == ctx)
        return 0;

    if (DetectSomeipRangeMatchComm(someip_state->pdu.message_type, sig_pdu))
        return SOMEIP_SIG_MATCH;

    return SOMEIP_SIG_NOMATCH;
}

static void DetectSomeipMessageTypeFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SomeipPdu *someip = (SomeipPdu *)ptr;

    if (someip)
        SCFree(someip);
}

static int DetectSomeipMessageTypeSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_SOMEIP) != 0)
        return -1;

    DetectDsizeData *sig_pdu = DetectSomeipRangeParse(str);
    if (sig_pdu == NULL)
        return -1;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        DetectSomeipFree(de_ctx, sig_pdu);
        return -1;
    }
    sm->type = DETECT_SOMEIP_MESSAGE_TYPE;
    sm->ctx = (void *)sig_pdu;

    SigMatchAppendSMToList(s, sm, someip_message_type);
#if 0
    SigMatchAppendSMToList(s, sm, DETECT_SM_LIST_MATCH);
    s->flags |= SIG_FLAG_REQUIRE_PACKET;
#endif
    return 0;
}

static void DetectSomeipServiceIdRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_SERVICE_ID].name = "someip.service.id";
    sigmatch_table[DETECT_SOMEIP_SERVICE_ID].desc = "match someip service id";
    sigmatch_table[DETECT_SOMEIP_SERVICE_ID].url = "vs";
    sigmatch_table[DETECT_SOMEIP_SERVICE_ID].AppLayerTxMatch = DetectSomeipServiceIdMatch;
    //sigmatch_table[DETECT_SOMEIP_SERVICE_ID].Match = DetectSomeipServiceIdPacketMatch;
    sigmatch_table[DETECT_SOMEIP_SERVICE_ID].Setup = DetectSomeipServiceIdSetup;
    sigmatch_table[DETECT_SOMEIP_SERVICE_ID].Free = DetectSomeipServiceIdFree;
    
    DetectAppLayerInspectEngineRegister("someip.service.id",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_service_id = DetectBufferTypeGetByName("someip.service.id");
}

static void DetectSomeipMethodIdRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_METHOD_ID].name = "someip.method.id";
    sigmatch_table[DETECT_SOMEIP_METHOD_ID].desc = "match someip method id";
    sigmatch_table[DETECT_SOMEIP_METHOD_ID].url = "vs";
    sigmatch_table[DETECT_SOMEIP_METHOD_ID].AppLayerTxMatch = DetectSomeipMethodIdMatch;
    //sigmatch_table[DETECT_SOMEIP_METHOD_ID].Match = DetectSomeipMethodIdPacketMatch;
    sigmatch_table[DETECT_SOMEIP_METHOD_ID].Setup = DetectSomeipMethodIdSetup;
    sigmatch_table[DETECT_SOMEIP_METHOD_ID].Free = DetectSomeipMethodIdFree;
    
    DetectAppLayerInspectEngineRegister("someip.method.id",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_method_id = DetectBufferTypeGetByName("someip.method.id");
}

static void DetectSomeipPayloadLenRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_PAYLOAD_LEN].name = "someip.payload.len";
    sigmatch_table[DETECT_SOMEIP_PAYLOAD_LEN].desc = "match someip payload len";
    sigmatch_table[DETECT_SOMEIP_PAYLOAD_LEN].url = "vs";
    sigmatch_table[DETECT_SOMEIP_PAYLOAD_LEN].AppLayerTxMatch = DetectSomeipPayloadLenMatch;
    //sigmatch_table[DETECT_SOMEIP_PAYLOAD_LEN].Match = DetectSomeipPayloadLenPacketMatch;
    sigmatch_table[DETECT_SOMEIP_PAYLOAD_LEN].Setup = DetectSomeipPayloadLenSetup;
    sigmatch_table[DETECT_SOMEIP_PAYLOAD_LEN].Free = DetectSomeipPayloadLenFree;
    
    DetectAppLayerInspectEngineRegister("someip.payload.len",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_payload_len = DetectBufferTypeGetByName("someip.payload.len");
}

static void DetectSomeipSessionIdRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_SESSION_ID].name = "someip.session.id";
    sigmatch_table[DETECT_SOMEIP_SESSION_ID].desc = "match someip session id";
    sigmatch_table[DETECT_SOMEIP_SESSION_ID].url = "vs";
    sigmatch_table[DETECT_SOMEIP_SESSION_ID].AppLayerTxMatch = DetectSomeipSessionIdMatch;
    //sigmatch_table[DETECT_SOMEIP_SESSION_ID].Match = DetectSomeipSessionIdPacketMatch;
    sigmatch_table[DETECT_SOMEIP_SESSION_ID].Setup = DetectSomeipSessionIdSetup;
    sigmatch_table[DETECT_SOMEIP_SESSION_ID].Free = DetectSomeipSessionIdFree;
    
    DetectAppLayerInspectEngineRegister("someip.session.id",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_session_id = DetectBufferTypeGetByName("someip.session.id");
}

static void DetectSomeipProtocolVerRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_PROTOCOL_VER].name = "someip.protocol.ver";
    sigmatch_table[DETECT_SOMEIP_PROTOCOL_VER].desc = "match someip protocol ver";
    sigmatch_table[DETECT_SOMEIP_PROTOCOL_VER].url = "vs";
    sigmatch_table[DETECT_SOMEIP_PROTOCOL_VER].AppLayerTxMatch = DetectSomeipProtocolVerMatch;
    //sigmatch_table[DETECT_SOMEIP_PROTOCOL_VER].Match = DetectSomeipProtocolVerPacketMatch;
    sigmatch_table[DETECT_SOMEIP_PROTOCOL_VER].Setup = DetectSomeipProtocolVerSetup;
    sigmatch_table[DETECT_SOMEIP_PROTOCOL_VER].Free = DetectSomeipProtocolVerFree;
    
    DetectAppLayerInspectEngineRegister("someip.protocol.ver",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_protocol_ver = DetectBufferTypeGetByName("someip.protocol.ver");
}

static void DetectSomeipInterfaceVerRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_INTERFACE_VER].name = "someip.interface.ver";
    sigmatch_table[DETECT_SOMEIP_INTERFACE_VER].desc = "match someip interface ver";
    sigmatch_table[DETECT_SOMEIP_INTERFACE_VER].url = "vs";
    sigmatch_table[DETECT_SOMEIP_INTERFACE_VER].AppLayerTxMatch = DetectSomeipInterfaceVerMatch;
    //sigmatch_table[DETECT_SOMEIP_INTERFACE_VER].Match = DetectSomeipInterfaceVerPacketMatch;
    sigmatch_table[DETECT_SOMEIP_INTERFACE_VER].Setup = DetectSomeipInterfaceVerSetup;
    sigmatch_table[DETECT_SOMEIP_INTERFACE_VER].Free = DetectSomeipInterfaceVerFree;
    
    DetectAppLayerInspectEngineRegister("someip.interface.ver",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_interface_ver = DetectBufferTypeGetByName("someip.interface.ver");
}

static void DetectSomeipMessageTypeRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_MESSAGE_TYPE].name = "someip.message.type";
    sigmatch_table[DETECT_SOMEIP_MESSAGE_TYPE].desc = "match someip message type";
    sigmatch_table[DETECT_SOMEIP_MESSAGE_TYPE].url = "vs";
    sigmatch_table[DETECT_SOMEIP_MESSAGE_TYPE].AppLayerTxMatch = DetectSomeipMessageTypeMatch;
    //sigmatch_table[DETECT_SOMEIP_MESSAGE_TYPE].Match = DetectSomeipMessageTypePacketMatch;
    sigmatch_table[DETECT_SOMEIP_MESSAGE_TYPE].Setup = DetectSomeipMessageTypeSetup;
    sigmatch_table[DETECT_SOMEIP_MESSAGE_TYPE].Free = DetectSomeipMessageTypeFree;
    
    DetectAppLayerInspectEngineRegister("someip.message.type",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_message_type = DetectBufferTypeGetByName("someip.message.type");
}

void DetectSomeipRegister(void)
{
    sigmatch_table[DETECT_SOMEIP_CLIENT_ID].name = "someip.client.id";
    sigmatch_table[DETECT_SOMEIP_CLIENT_ID].desc = "match someip client id";
    sigmatch_table[DETECT_SOMEIP_CLIENT_ID].url = "vs";
    sigmatch_table[DETECT_SOMEIP_CLIENT_ID].AppLayerTxMatch = DetectSomeipMatch;
    //sigmatch_table[DETECT_SOMEIP_CLIENT_ID].Match = DetectSomeipPacketMatch;
    sigmatch_table[DETECT_SOMEIP_CLIENT_ID].Setup = DetectSomeipSetup;
    sigmatch_table[DETECT_SOMEIP_CLIENT_ID].Free = DetectSomeipFree;
    
    /* set up the PCRE for sig-rule keyword parsing */
    DetectSetupParseRegexes(PARSE_REGEX, &parse_regex);

    /* set up the PCRE for sig-rule range parsing */
    DetectSetupParseRegexes(PARSE_REGEX_SOMEIP_RANGE, &parse_regex_range_size);

    DetectAppLayerInspectEngineRegister("someip.client.id",
            ALPROTO_SOMEIP, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectSomeipClientIdsGeneric);

    someip_client_id = DetectBufferTypeGetByName("someip.client.id");

    DetectSomeipServiceIdRegister();
    DetectSomeipMethodIdRegister();
    DetectSomeipPayloadLenRegister();
    DetectSomeipSessionIdRegister();
    DetectSomeipProtocolVerRegister();
    DetectSomeipInterfaceVerRegister();
    DetectSomeipMessageTypeRegister();
}
