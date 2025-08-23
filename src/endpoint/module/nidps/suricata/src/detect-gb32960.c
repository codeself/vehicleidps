#include "suricata-common.h"
#include "debug.h"
#include "decode.h"
#include "threads.h"
#include "detect-gb32960.h"
#include "app-layer-gb32960.h"
#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-dsize.h"
#include "util-byte.h"

#define GB32960_SIG_OK      0
#define GB32960_SIG_FAIL    -1

#define GB32960_SIG_NOMATCH 0
#define GB32960_SIG_MATCH   1

//0-65535
#define GB32960_PARSE_REGEX "^\\s*(<|>|=)?\\s*([0-9]{1,5})\\s*(?:(<>)\\s*([0-9]{1,5}))?\\s*$"
static DetectParseRegex parse_regex_range_size;

static int gb32960_start_check_id = 0;
static int gb32960_cmd_check_id = 0;
static int gb32960_uuid_check_id = 0;
static int gb32960_cipher_mode_check_id = 0;
static int gb32960_data_len_check_id = 0;

static uint8_t DetectGb32960StrIsNum(char *str)
{
    size_t i = 0;
    size_t str_len = 0;

    if (NULL == str)
        return GB32960_SIG_NOMATCH;

    str_len = strlen(str);
    for (i = 0; i < str_len; i++)
        if (str[i] < '0' || str[i] > '9')
            return GB32960_SIG_NOMATCH;

    return GB32960_SIG_MATCH;
}

static void DetectGb32960Free(DetectEngineCtx *de_ctx, void *ptr)
{
    if (ptr)
        SCFree(ptr);
}

static int DetectEngineInspectGb32960ClientIdsGeneric(ThreadVars *tv,
        DetectEngineCtx *de_ctx, DetectEngineThreadCtx *det_ctx,
        const Signature *s, const SigMatchData *smd,
        Flow *f, uint8_t flags, void *alstate,
        void *txv, uint64_t tx_id)
{
    return DetectEngineInspectGenericList(tv, de_ctx, det_ctx, s, smd,
                                          f, flags, alstate, txv, tx_id);
}

static uint8_t DetectGb32960RangeMatchComm(uint16_t target, DetectDsizeData *sig)
{
    if (NULL == sig)
        return GB32960_SIG_NOMATCH;

    if (DETECTDSIZE_LT == sig->mode) {
        if (target < sig->dsize)
            return GB32960_SIG_MATCH;

    } else if (DETECTDSIZE_GT == sig->mode) {
        if (target > sig->dsize)
            return GB32960_SIG_MATCH;

    } else if (DETECTDSIZE_EQ == sig->mode) {
        if (target == sig->dsize)
            return GB32960_SIG_MATCH;

    } else if (DETECTDSIZE_RA == sig->mode) {
        if ((target > sig->dsize)
            && (target < sig->dsize2))
            return GB32960_SIG_MATCH;

    } else {
        return GB32960_SIG_NOMATCH;
    }

    return GB32960_SIG_NOMATCH;
}

static DetectDsizeData *DetectGb32960RangeParse (const char *rawstr)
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
        SCLogError(SC_ERR_PCRE_MATCH,"gb32960 range Parse error %s", rawstr);
        goto error;
    }

    res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 1, mode, sizeof(mode));
    if (res < 0) {
        SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"gb32960 range  pcre_copy_substring failed");
        goto error;
    }
    SCLogDebug("mode \"%s\"", mode);

    res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 2, value1, sizeof(value1));
    if (res < 0) {
        SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"gb32960 range pcre_copy_substring failed");
        goto error;
    }
    SCLogDebug("value1 \"%s\"", value1);

    if (ret > 3) {
        res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 3, range, sizeof(range));
        if (res < 0) {
            SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"gb32960 range pcre_copy_substring failed");
            goto error;
        }
        SCLogDebug("someip range \"%s\"", range);

        if (ret > 4) {
            res = pcre_copy_substring((char *)rawstr, ov, MAX_SUBSTRINGS, 4, value2, sizeof(value2));
            if (res < 0) {
                SCLogError(SC_ERR_PCRE_GET_SUBSTRING,"gb32960 range pcre_copy_substring failed");
                goto error;
            }
            SCLogDebug("gb32960 range value2 \"%s\"", value2);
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
            SCLogError(SC_ERR_INVALID_ARGUMENT,"gb32960 Range specified but mode also set");
            goto error;
        }
        dd->mode = DETECTDSIZE_RA;
    }

    /** set the first dsize value */
    if (StringParseUint16(&dd->dsize,10,strlen(value1),value1) <= 0) {
        SCLogError(SC_ERR_INVALID_ARGUMENT, "gb32960 range Invalid size value1:\"%s\"", value1);
        goto error;
    }

    /** set the second dsize value if specified */
    if (strlen(value2) > 0) {
        if (dd->mode != DETECTDSIZE_RA) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"gb32960 range Multiple dsize values specified but mode is not range");
            goto error;
        }

        if (StringParseUint16(&dd->dsize2,10,strlen(value2),value2) <= 0) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"gb32960 range Invalid size value2:\"%s\"",value2);
            goto error;
        }

        if (dd->dsize2 <= dd->dsize) {
            SCLogError(SC_ERR_INVALID_ARGUMENT,"gb32960 range dsize2:%"PRIu16" <= dsize:%"PRIu16"",dd->dsize2,dd->dsize);
            goto error;
        }
    }

    SCLogDebug("gb32960 range dsize parsed successfully dsize: %"PRIu16" dsize2: %"PRIu16"",dd->dsize,dd->dsize2);
    return dd;

error:
    if (dd)
        SCFree(dd);
    return NULL;
}
static int DetectGb32960StartSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_GB32960) != 0)
        return GB32960_SIG_FAIL;

    DetectGb32960Start *sig = SCMalloc(sizeof(DetectGb32960Start));
    if (sig == NULL)
        return GB32960_SIG_FAIL;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        SCFree(sig);
        return GB32960_SIG_FAIL;
    }

    memset(sig, 0, sizeof(DetectGb32960Start));
    sig->enable = 1;

    sm->type = (uint8_t)DETECT_GB32960_START_CH;
    sm->ctx = (void *)sig;

    SigMatchAppendSMToList(s, sm, gb32960_start_check_id);

    return GB32960_SIG_OK;
}

static int DetectGb32960StartMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    Gb32960State *gb32960_state = (Gb32960State *)state;
    DetectGb32960Start *sig = (DetectGb32960Start *)ctx;

    if (NULL == gb32960_state
        || NULL == sig
        || 0 == sig->enable)
        return GB32960_SIG_NOMATCH;

    if (('#' != gb32960_state->hdr.start_ch[0])
        || ('#' != gb32960_state->hdr.start_ch[1]))
        return GB32960_SIG_MATCH;

    return GB32960_SIG_NOMATCH;
}

static void DetectGb32960StartRegister(void)
{
    sigmatch_table[DETECT_GB32960_START_CH].name = "gb32960.start.check";
    sigmatch_table[DETECT_GB32960_START_CH].desc = "match gb32960 start '##' ";
    sigmatch_table[DETECT_GB32960_START_CH].url = "vs";
    sigmatch_table[DETECT_GB32960_START_CH].AppLayerTxMatch = DetectGb32960StartMatch;
    //sigmatch_table[DETECT_GB32960_START_CH].Match = DetectGb32960StartMatch;
    sigmatch_table[DETECT_GB32960_START_CH].Setup = DetectGb32960StartSetup;
    sigmatch_table[DETECT_GB32960_START_CH].Free = DetectGb32960Free;
    sigmatch_table[DETECT_GB32960_START_CH].flags |= SIGMATCH_NOOPT;

    DetectAppLayerInspectEngineRegister("gb32960.start.check",
            ALPROTO_GB32960, SIG_FLAG_TOCLIENT, 0,
            //ALPROTO_GB32960, SIG_FLAG_TOSERVER, 0,
            DetectEngineInspectGb32960ClientIdsGeneric);

    gb32960_start_check_id = DetectBufferTypeGetByName("gb32960.start.check");
}

static int DetectGb32960CmdMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    Gb32960State *gb32960_state = (Gb32960State *)state;
    DetectDsizeData *sig = (DetectDsizeData *)ctx;

    if (NULL == gb32960_state
        || NULL == sig)
        return GB32960_SIG_NOMATCH;
   
    return DetectGb32960RangeMatchComm(*((uint16_t *)(gb32960_state->hdr.cmd)), sig);
}

static int DetectGb32960CmdSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_GB32960) != 0)
        return GB32960_SIG_FAIL;

    DetectDsizeData *sig = DetectGb32960RangeParse (str);
    if (sig == NULL)
        return GB32960_SIG_FAIL;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        SCFree(sig);
        return GB32960_SIG_FAIL;
    }

    sm->type = (uint8_t)DETECT_GB32960_CMD;
    sm->ctx = (void *)sig;

    SigMatchAppendSMToList(s, sm, gb32960_cmd_check_id);

    return GB32960_SIG_OK;
}

static void DetectGb32960CmdRegister(void)
{
    sigmatch_table[DETECT_GB32960_CMD].name = "gb32960.cmd";
    sigmatch_table[DETECT_GB32960_CMD].desc = "match gb32960 cmd ";
    sigmatch_table[DETECT_GB32960_CMD].url = "vs";
    sigmatch_table[DETECT_GB32960_CMD].AppLayerTxMatch = DetectGb32960CmdMatch;
    sigmatch_table[DETECT_GB32960_CMD].Setup = DetectGb32960CmdSetup;
    sigmatch_table[DETECT_GB32960_CMD].Free = DetectGb32960Free;

    DetectAppLayerInspectEngineRegister("gb32960.cmd",
            ALPROTO_GB32960, SIG_FLAG_TOCLIENT, 0,
            DetectEngineInspectGb32960ClientIdsGeneric);

    gb32960_cmd_check_id = DetectBufferTypeGetByName("gb32960.cmd");
}

static int DetectGb32960UuidMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    Gb32960State *gb32960_state = (Gb32960State *)state;
    char *sig = (char *)ctx;

    if (NULL == gb32960_state
        || NULL == sig)
        return GB32960_SIG_NOMATCH;

    if (0 == memcmp(sig, gb32960_state->hdr.uuid, 17))
        return GB32960_SIG_MATCH;

    return GB32960_SIG_NOMATCH;
}

static int DetectGb32960UuidSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    size_t sig_len = 0;

    if (NULL == de_ctx
        || NULL == s
        || NULL == str)
        return GB32960_SIG_FAIL;

    if (DetectSignatureSetAppProto(s, ALPROTO_GB32960) != 0)
        return GB32960_SIG_FAIL;

    //gb32960 define len 17
    sig_len = strlen(str);
    if (sig_len > 17)
        return GB32960_SIG_FAIL;
    
    char *sig = SCMalloc(17); 
    if (sig == NULL)
        return GB32960_SIG_FAIL;
    memset(sig, 0, 17);

    if (sig_len < 17)
        memcpy(sig, str, sig_len);
    else
        memcpy(sig, str, 17);

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        SCFree(sig);
        return GB32960_SIG_FAIL;
    }

    sm->type = (uint8_t)DETECT_GB32960_UUID;
    sm->ctx = (void *)sig;

    SigMatchAppendSMToList(s, sm, gb32960_uuid_check_id);

    return GB32960_SIG_OK;
}

static void DetectGb32960UuidRegister(void)
{
    sigmatch_table[DETECT_GB32960_UUID].name = "gb32960.uuid";
    sigmatch_table[DETECT_GB32960_UUID].desc = "match gb32960 uuid ";
    sigmatch_table[DETECT_GB32960_UUID].url = "vs";
    sigmatch_table[DETECT_GB32960_UUID].AppLayerTxMatch = DetectGb32960UuidMatch;
    sigmatch_table[DETECT_GB32960_UUID].Setup = DetectGb32960UuidSetup;
    sigmatch_table[DETECT_GB32960_UUID].Free = DetectGb32960Free;

    DetectAppLayerInspectEngineRegister("gb32960.uuid",
            ALPROTO_GB32960, SIG_FLAG_TOCLIENT, 0,
            DetectEngineInspectGb32960ClientIdsGeneric);

    gb32960_uuid_check_id = DetectBufferTypeGetByName("gb32960.uuid");
}

static int DetectGb32960CipherModeMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    Gb32960State *gb32960_state = (Gb32960State *)state;
    uint8_t *sig = (uint8_t *)ctx;

    if (NULL == gb32960_state
        || NULL == sig)
        return GB32960_SIG_NOMATCH;

    if (*sig == gb32960_state->hdr.cipher_mode)
        return GB32960_SIG_MATCH;

    return GB32960_SIG_NOMATCH;
}

static int DetectGb32960CipherModeSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    int s2i = 0;
    uint8_t *sig = NULL;

    if (NULL == de_ctx
        || NULL == s
        || NULL == str)
        return GB32960_SIG_FAIL;

    if (DetectSignatureSetAppProto(s, ALPROTO_GB32960) != 0)
        return GB32960_SIG_FAIL;

    if (GB32960_SIG_NOMATCH == DetectGb32960StrIsNum((char *)str))
        return GB32960_SIG_FAIL;

    s2i = atoi(str);
    sig = SCMalloc(sizeof(uint8_t));
    if (NULL == sig)
        return GB32960_SIG_FAIL;

    *sig = s2i;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        SCFree(sig);
        return GB32960_SIG_FAIL;
    }

    sm->type = (uint8_t)DETECT_GB32960_CIPHER_MODE;
    sm->ctx = (void *)sig;

    SigMatchAppendSMToList(s, sm, gb32960_cipher_mode_check_id);

    return GB32960_SIG_OK;
}

static void DetectGb32960CipherModeRegister(void)
{
    sigmatch_table[DETECT_GB32960_CIPHER_MODE].name = "gb32960.cipher.mode";
    sigmatch_table[DETECT_GB32960_CIPHER_MODE].desc = "match gb32960 cipher mode";
    sigmatch_table[DETECT_GB32960_CIPHER_MODE].url = "vs";
    sigmatch_table[DETECT_GB32960_CIPHER_MODE].AppLayerTxMatch = DetectGb32960CipherModeMatch;
    sigmatch_table[DETECT_GB32960_CIPHER_MODE].Setup = DetectGb32960CipherModeSetup;
    sigmatch_table[DETECT_GB32960_CIPHER_MODE].Free = DetectGb32960Free;

    DetectAppLayerInspectEngineRegister("gb32960.cipher.mode",
            ALPROTO_GB32960, SIG_FLAG_TOCLIENT, 0,
            DetectEngineInspectGb32960ClientIdsGeneric);

    gb32960_cipher_mode_check_id = DetectBufferTypeGetByName("gb32960.cipher.mode");
}

static int DetectGb32960DataLenMatch(DetectEngineThreadCtx *det_ctx,
                               Flow *f, uint8_t flags, void *state,
                               void *txv, const Signature *s,
                               const SigMatchCtx *ctx)
{
    Gb32960State *gb32960_state = (Gb32960State *)state;
    DetectDsizeData *sig = (DetectDsizeData *)ctx;

    if (NULL == gb32960_state
        || NULL == sig)
        return GB32960_SIG_NOMATCH;

    return DetectGb32960RangeMatchComm(*((uint16_t *)(gb32960_state->hdr.data_len)), sig);
}

static int DetectGb32960DataLenSetup(DetectEngineCtx *de_ctx, Signature *s, const char *str)
{
    if (DetectSignatureSetAppProto(s, ALPROTO_GB32960) != 0)
        return GB32960_SIG_FAIL;

    DetectDsizeData *sig = DetectGb32960RangeParse (str);
    if (sig == NULL)
        return GB32960_SIG_FAIL;

    SigMatch *sm = SigMatchAlloc();
    if (sm == NULL) {
        SCFree(sig);
        return GB32960_SIG_FAIL;
    }

    sm->type = (uint8_t)DETECT_GB32960_DATA_LEN;
    sm->ctx = (void *)sig;

    SigMatchAppendSMToList(s, sm, gb32960_data_len_check_id);

    return GB32960_SIG_OK;
}

static void DetectGb32960DataLenRegister(void)
{
    sigmatch_table[DETECT_GB32960_DATA_LEN].name = "gb32960.data.len";
    sigmatch_table[DETECT_GB32960_DATA_LEN].desc = "match gb32960 data len";
    sigmatch_table[DETECT_GB32960_DATA_LEN].url = "vs";
    sigmatch_table[DETECT_GB32960_DATA_LEN].AppLayerTxMatch = DetectGb32960DataLenMatch;
    sigmatch_table[DETECT_GB32960_DATA_LEN].Setup = DetectGb32960DataLenSetup;
    sigmatch_table[DETECT_GB32960_DATA_LEN].Free = DetectGb32960Free;

    DetectAppLayerInspectEngineRegister("gb32960.data.len",
            ALPROTO_GB32960, SIG_FLAG_TOCLIENT, 0,
            DetectEngineInspectGb32960ClientIdsGeneric);

    gb32960_data_len_check_id = DetectBufferTypeGetByName("gb32960.data.len");
}

void DetectGb32960Register(void)
{
    DetectSetupParseRegexes(GB32960_PARSE_REGEX, &parse_regex_range_size);

    DetectGb32960StartRegister();    
    DetectGb32960CmdRegister();
    DetectGb32960UuidRegister();
    DetectGb32960CipherModeRegister();
    DetectGb32960DataLenRegister();

}
