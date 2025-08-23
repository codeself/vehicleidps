#include "suricata-common.h"
#include "debug.h"
#include "decode.h"
#include "threads.h"

#include "app-layer-protos.h"
#include "app-layer-parser.h"
#include "app-layer-gb32960.h"
#include "util-debug.h"
#include "app-layer-detect-proto.h"

static AppLayerResult Gb32960ParseClientRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
                         const uint8_t *input, uint32_t input_len,
                         void *local_data, const uint8_t flags)
{
    Gb32960Hdr *hdr = NULL;
    Gb32960State *gb32960_state = (Gb32960State *)alstate;
    uint16_t *u16_data = NULL;

    if (NULL == input
        || 0 == input_len
        || NULL == alstate
        || input_len <= sizeof(Gb32960Hdr))
        SCReturnStruct(APP_LAYER_ERROR);
    
    hdr = (Gb32960Hdr *)input;

    u16_data = (uint16_t *)(gb32960_state->hdr.cmd);
    *u16_data = ntohs(*(uint16_t *)(hdr->cmd));

    u16_data = (uint16_t *)(gb32960_state->hdr.data_len);
    *u16_data = ntohs(*(uint16_t *)(hdr->data_len));
    
    memcpy(gb32960_state->hdr.start_ch, hdr->start_ch, 2);
    gb32960_state->hdr.cipher_mode = hdr->cipher_mode;
    memcpy(gb32960_state->hdr.uuid, hdr->uuid, 17);

    SCReturnStruct(APP_LAYER_OK);
}

static AppLayerResult Gb32960ParseServerRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
                         const uint8_t *input, uint32_t input_len,
                         void *local_data, const uint8_t flags)
{
    Gb32960ParseClientRecord(f, alstate, pstate, input, input_len, local_data, flags);
    SCReturnStruct(APP_LAYER_OK);
}

static void *Gb32960StateAlloc(void *orig_state, AppProto proto_orig)
{
    Gb32960State *gb32960_state = SCMalloc(sizeof(Gb32960State));
    if (unlikely(gb32960_state == NULL))
        return NULL;
    
    memset(gb32960_state, 0, sizeof(Gb32960State));

    return (void *)gb32960_state;
}

static void Gb32960StateFree(void *p)
{
    if (p)
        SCFree(p);
}

static void *Gb32960GetTx(void *state, uint64_t tx_id)
{
    Gb32960State *gb32960_state = (Gb32960State *)state;
    
    return gb32960_state;
}

static uint64_t Gb32960GetTxCnt(void *state)
{
    /* single tx */
    return 1;
}

static void Gb32960StateTransactionFree(void *state, uint64_t tx_id)
{
    /* do nothing */
}

static int Gb32960GetAlstateProgress(void *tx, uint8_t direction)
{
    return 0;
}

static int Gb32960GetAlstateProgressCompletionStatus(uint8_t direction)
{
    return 0;
}

static DetectEngineState *Gb32960GetTxDetectState(void *vtx)
{
    Gb32960State *gb32960_state = (Gb32960State *)vtx;

    return gb32960_state->de_state;
}

static int Gb32960SetTxDetectState(void *vtx, DetectEngineState *de_state)
{
    Gb32960State *gb32960_state = (Gb32960State *)vtx;
    gb32960_state->de_state = de_state;

    return 0;
}

static AppLayerTxData *Gb32960GetTxData(void *vtx)
{
    Gb32960State *gb32960_state = (Gb32960State *)vtx;

    return &gb32960_state->tx_data;
}

static uint16_t Gb32960ProbingParser(Flow *f,
                                    uint8_t direction,
                                    const uint8_t *input,
                                    uint32_t    input_len,
                                    uint8_t *rdir)
{
    if (input_len < sizeof(Gb32960Hdr))
        return ALPROTO_FAILED;

    return ALPROTO_GB32960;
}

void RegisterGb32960Parsers(void)
{
    const char *proto_name = "gb32960";

    if (AppLayerProtoDetectConfProtoDetectionEnabled("tcp", proto_name)) {
        AppLayerProtoDetectRegisterProtocol(ALPROTO_GB32960, proto_name);

        if (RunmodeIsUnittests()) {
            AppLayerProtoDetectPPRegister(IPPROTO_TCP,
                                          "1000",
                                          ALPROTO_GB32960,
                                          0, 3,
                                          STREAM_TOSERVER,
                                          Gb32960ProbingParser, NULL);
        } else {
            if (AppLayerProtoDetectPPParseConfPorts("tcp", IPPROTO_TCP,
                                                    proto_name, ALPROTO_GB32960,
                                                    0, 3,
                                                    Gb32960ProbingParser, NULL) == 0) {
                SCLogConfig("no gb32960 config found, "
                            "enabling gb32960 detection on port 10000.");
                AppLayerProtoDetectPPRegister(IPPROTO_TCP,
                                              "1000",
                                              ALPROTO_GB32960,
                                              0, 3,
                                              STREAM_TOSERVER,
                                              Gb32960ProbingParser, NULL);
            }
        }
    }

    if (AppLayerParserConfParserEnabled("tcp", proto_name)) {
        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_GB32960, STREAM_TOCLIENT,
                                     Gb32960ParseServerRecord);//parser response
        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_GB32960, STREAM_TOSERVER,
                                     Gb32960ParseClientRecord);//parser request

        //see ValidateParserProto()
        AppLayerParserRegisterStateFuncs(IPPROTO_TCP, ALPROTO_GB32960, Gb32960StateAlloc, Gb32960StateFree);
        AppLayerParserRegisterGetTx(IPPROTO_TCP, ALPROTO_GB32960, Gb32960GetTx);
        AppLayerParserRegisterGetTxCnt(IPPROTO_TCP, ALPROTO_GB32960, Gb32960GetTxCnt);
        AppLayerParserRegisterTxFreeFunc(IPPROTO_TCP, ALPROTO_GB32960, Gb32960StateTransactionFree);
        AppLayerParserRegisterGetStateProgressFunc(IPPROTO_TCP, ALPROTO_GB32960, Gb32960GetAlstateProgress);
        AppLayerParserRegisterDetectStateFuncs(IPPROTO_TCP, ALPROTO_GB32960,
                                               Gb32960GetTxDetectState, Gb32960SetTxDetectState);
        AppLayerParserRegisterTxDataFunc(IPPROTO_TCP, ALPROTO_GB32960, Gb32960GetTxData);
    }

    AppLayerParserRegisterParserAcceptableDataDirection(IPPROTO_TCP, ALPROTO_GB32960, STREAM_TOCLIENT|STREAM_TOSERVER);

    AppLayerParserRegisterGetStateProgressCompletionStatus(ALPROTO_GB32960,
                                                               Gb32960GetAlstateProgressCompletionStatus);

}
