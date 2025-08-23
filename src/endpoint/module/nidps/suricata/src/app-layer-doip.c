#include "suricata-common.h"
#include "debug.h"
#include "decode.h"
#include "threads.h"

#include "app-layer-protos.h"
#include "app-layer-parser.h"
#include "app-layer-doip.h"
#include "util-debug.h"
#include "app-layer-detect-proto.h"

static AppLayerResult DoipParseClientRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
                         const uint8_t *input, uint32_t input_len,
                         void *local_data, const uint8_t flags)
{
    DoipPdu *pdu = NULL;
    DoipState *doip_state = (DoipState *)alstate;
    uint16_t *u16_data = NULL;
    uint32_t *u32_data = NULL;

    if (NULL == input
        || 0 == input_len
        || NULL == alstate
        || input_len <= sizeof(DoipPdu))
        SCReturnStruct(APP_LAYER_ERROR);

    pdu = (DoipPdu *)input;

    doip_state->pdu.protocol_ver = pdu->protocol_ver;
    doip_state->pdu.inverse_protocol_ver = pdu->inverse_protocol_ver;

    u16_data = (uint16_t *)(doip_state->pdu.payload_type);
    *u16_data = ntohs(*(uint16_t *)((void *)(pdu->payload_type)));

    u32_data = (uint32_t *)(doip_state->pdu.payload_len);
    *u32_data = ntohl(*(uint32_t *)((void *)(pdu->payload_len)));
    
    SCReturnStruct(APP_LAYER_OK);
}

static AppLayerResult DoipParseServerRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
                         const uint8_t *input, uint32_t input_len,
                         void *local_data, const uint8_t flags)
{
    SCReturnStruct(APP_LAYER_OK);
}

static void *DoipStateAlloc(void *orig_state, AppProto proto_orig)
{
    DoipState *doip_state = SCMalloc(sizeof(DoipState));
    if (unlikely(doip_state == NULL))
        return NULL;
    memset(doip_state, 0, sizeof(DoipState));

    return (void *)doip_state;
}

static void DoipStateFree(void *p)
{
    if (p)
        SCFree(p);
}

static void *DoipGetTx(void *state, uint64_t tx_id)
{
    DoipState *doip_state = (DoipState *)state;
    
    return doip_state;
}

static uint64_t DoipGetTxCnt(void *state)
{
    /* single tx */
    return 1;
}

static void DoipStateTransactionFree(void *state, uint64_t tx_id)
{
    /* do nothing */
}

static int DoipGetAlstateProgress(void *tx, uint8_t direction)
{
    return 0;
}

static int DoipGetAlstateProgressCompletionStatus(uint8_t direction)
{
    return 0;
}

static DetectEngineState *DoipGetTxDetectState(void *vtx)
{
    DoipState *doip_state = (DoipState *)vtx;
    
    return doip_state->de_state;
}

static int DoipSetTxDetectState(void *vtx, DetectEngineState *de_state)
{
    DoipState *doip_state = (DoipState *)vtx;
    
    doip_state->de_state = de_state;

    return 0;
}

static AppLayerTxData *DoipGetTxData(void *vtx)
{
    DoipState *doip_state = (DoipState *)vtx;
    return &doip_state->tx_data;
}

static uint16_t DoipProbingParser(Flow *f,
                                    uint8_t direction,
                                    const uint8_t *input,
                                    uint32_t    input_len,
                                    uint8_t *rdir)
{
    if (input_len < sizeof(DoipPdu))
        return ALPROTO_FAILED;

    return ALPROTO_DOIP;
}

void RegisterDoipParsers(void)
{
    uint8_t flag = 0;
    const char *proto_name = "doip";

    if (AppLayerProtoDetectConfProtoDetectionEnabled("tcp", proto_name)) {
        AppLayerProtoDetectRegisterProtocol(ALPROTO_DOIP, proto_name);

        if (RunmodeIsUnittests()) {
            AppLayerProtoDetectPPRegister(IPPROTO_TCP,
                                          "13400",
                                          ALPROTO_DOIP,
                                          0, 3,
                                          STREAM_TOSERVER,
                                          DoipProbingParser, NULL);
        } else {
            if (AppLayerProtoDetectPPParseConfPorts("tcp", IPPROTO_TCP,
                                                    proto_name, ALPROTO_DOIP,
                                                    0, 3,
                                                    DoipProbingParser, NULL) == 0) {
                SCLogConfig("no doip config found, "
                            "enabling doip detection on port 13400(TCP).");
                AppLayerProtoDetectPPRegister(IPPROTO_TCP,
                                              "13400",
                                              ALPROTO_DOIP,
                                              0, 3,
                                              STREAM_TOSERVER,
                                              DoipProbingParser, NULL);
            }
        }
        
        flag = 1;
    }
    
    if (AppLayerProtoDetectConfProtoDetectionEnabled("udp", proto_name)) {
        if (0 == flag)
            AppLayerProtoDetectRegisterProtocol(ALPROTO_DOIP, proto_name);

        if (RunmodeIsUnittests()) {
            AppLayerProtoDetectPPRegister(IPPROTO_UDP,
                                          "13400",
                                          ALPROTO_DOIP,
                                          0, 3,
                                          STREAM_TOSERVER,
                                          DoipProbingParser, NULL);
        } else {
            if (AppLayerProtoDetectPPParseConfPorts("udp", IPPROTO_UDP,
                                                    proto_name, ALPROTO_DOIP,
                                                    0, 3,
                                                    DoipProbingParser, NULL) == 0) {
                SCLogConfig("no doip config found, "
                            "enabling doip detection on port 13400(UDP).");
                AppLayerProtoDetectPPRegister(IPPROTO_UDP,
                                              "13400",
                                              ALPROTO_DOIP,
                                              0, 3,
                                              STREAM_TOSERVER,
                                              DoipProbingParser, NULL);
            }
        }
        
        flag = 1;
    }

    if (0 == flag) {
        SCLogConfig("Protocol detection and parser disabled for %s protocol",
                  proto_name);
        return;
    }

    if (AppLayerParserConfParserEnabled("tcp", proto_name)) {
        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_DOIP, STREAM_TOSERVER,
                                     DoipParseClientRecord);

        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_DOIP, STREAM_TOCLIENT,
                                     DoipParseServerRecord);

        //see ValidateParserProto()
        AppLayerParserRegisterStateFuncs(IPPROTO_TCP, ALPROTO_DOIP, DoipStateAlloc, DoipStateFree);
        AppLayerParserRegisterGetTx(IPPROTO_TCP, ALPROTO_DOIP, DoipGetTx);
        AppLayerParserRegisterGetTxCnt(IPPROTO_TCP, ALPROTO_DOIP, DoipGetTxCnt);
        AppLayerParserRegisterTxFreeFunc(IPPROTO_TCP, ALPROTO_DOIP, DoipStateTransactionFree);
        AppLayerParserRegisterGetStateProgressFunc(IPPROTO_TCP, ALPROTO_DOIP, DoipGetAlstateProgress);
        AppLayerParserRegisterDetectStateFuncs(IPPROTO_TCP, ALPROTO_DOIP,
                                               DoipGetTxDetectState, DoipSetTxDetectState);
        AppLayerParserRegisterTxDataFunc(IPPROTO_TCP, ALPROTO_DOIP, DoipGetTxData);
    }

    if (AppLayerParserConfParserEnabled("udp", proto_name)) {
        AppLayerParserRegisterParser(IPPROTO_UDP, ALPROTO_DOIP, STREAM_TOSERVER,
                                     DoipParseClientRecord);

        AppLayerParserRegisterParser(IPPROTO_UDP, ALPROTO_DOIP, STREAM_TOCLIENT,
                                     DoipParseServerRecord);

        //see ValidateParserProto()
        AppLayerParserRegisterStateFuncs(IPPROTO_UDP, ALPROTO_DOIP, DoipStateAlloc, DoipStateFree);
        AppLayerParserRegisterGetTx(IPPROTO_UDP, ALPROTO_DOIP, DoipGetTx);
        AppLayerParserRegisterGetTxCnt(IPPROTO_UDP, ALPROTO_DOIP, DoipGetTxCnt);
        AppLayerParserRegisterTxFreeFunc(IPPROTO_UDP, ALPROTO_DOIP, DoipStateTransactionFree);
        AppLayerParserRegisterGetStateProgressFunc(IPPROTO_UDP, ALPROTO_DOIP, DoipGetAlstateProgress);
        AppLayerParserRegisterDetectStateFuncs(IPPROTO_UDP, ALPROTO_DOIP,
                                               DoipGetTxDetectState, DoipSetTxDetectState);
        AppLayerParserRegisterTxDataFunc(IPPROTO_UDP, ALPROTO_DOIP, DoipGetTxData);
    }

    AppLayerParserRegisterParserAcceptableDataDirection(IPPROTO_TCP, ALPROTO_DOIP, STREAM_TOSERVER | STREAM_TOCLIENT);
    AppLayerParserRegisterParserAcceptableDataDirection(IPPROTO_UDP, ALPROTO_DOIP, STREAM_TOSERVER | STREAM_TOCLIENT);

    AppLayerParserRegisterGetStateProgressCompletionStatus(ALPROTO_DOIP,
                                                               DoipGetAlstateProgressCompletionStatus);

}
