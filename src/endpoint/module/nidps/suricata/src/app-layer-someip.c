#include "suricata-common.h"
#include "debug.h"
#include "decode.h"
#include "threads.h"

#include "app-layer-protos.h"
#include "app-layer-parser.h"
#include "app-layer-someip.h"
#include "util-debug.h"
#include "app-layer-detect-proto.h"

static AppLayerResult SomeipParseClientRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
                         const uint8_t *input, uint32_t input_len,
                         void *local_data, const uint8_t flags)
{
    SomeipPdu *pdu = NULL;
    SomeipState *someip_state = (SomeipState *)alstate;
    uint16_t *u16_data = NULL;
    uint32_t *u32_data = NULL;

    if (NULL == input
        || 0 == input_len
        || NULL == alstate
        || input_len <= sizeof(SomeipPdu))
        SCReturnStruct(APP_LAYER_ERROR);
    
    pdu = (SomeipPdu *)input;

    u16_data = (uint16_t *)(someip_state->pdu.service_id);
    *u16_data = ntohs(*(uint16_t *)(pdu->service_id));

    u16_data = (uint16_t *)(someip_state->pdu.method_id);
    *u16_data = ntohs(*(uint16_t *)(pdu->method_id));

    u32_data = (uint32_t *)(someip_state->pdu.payload_len);
    *u32_data = ntohl(*(uint32_t *)(pdu->payload_len));

    u32_data = (uint32_t *)(someip_state->pdu.payload_len);
    *u32_data = ntohl(*(uint32_t *)(pdu->payload_len));

    u16_data = (uint16_t *)(someip_state->pdu.client_id);
    *u16_data = ntohs(*(uint16_t *)(pdu->client_id));

    u16_data = (uint16_t *)(someip_state->pdu.session_id);
    *u16_data = ntohs(*(uint16_t *)(pdu->session_id));

    someip_state->pdu.protocol_ver = pdu->protocol_ver;
    someip_state->pdu.interface_ver = pdu->interface_ver;
    someip_state->pdu.message_type = pdu->message_type;

    SCReturnStruct(APP_LAYER_OK);
}

static AppLayerResult SomeipParseServerRecord(Flow *f, void *alstate, AppLayerParserState *pstate,
                         const uint8_t *input, uint32_t input_len,
                         void *local_data, const uint8_t flags)
{
    SCReturnStruct(APP_LAYER_OK);
}

static void *SomeipStateAlloc(void *orig_state, AppProto proto_orig)
{
    SomeipState *someip_state = SCMalloc(sizeof(SomeipState));
    if (unlikely(someip_state == NULL))
        return NULL;
    memset(someip_state, 0, sizeof(SomeipState));

    return (void *)someip_state;
}

static void SomeipStateFree(void *p)
{
    if (p)
        SCFree(p);
}

static void *SomeipGetTx(void *state, uint64_t tx_id)
{
    SomeipState *someip_state = (SomeipState *)state;
    return someip_state;
}

static uint64_t SomeipGetTxCnt(void *state)
{
    /* single tx */
    return 1;
}

static void SomeipStateTransactionFree(void *state, uint64_t tx_id)
{
    /* do nothing */
}

static int SomeipGetAlstateProgress(void *tx, uint8_t direction)
{
    return 0;
}

static int SomeipGetAlstateProgressCompletionStatus(uint8_t direction)
{
    return 0;
}

static DetectEngineState *SomeipGetTxDetectState(void *vtx)
{
    SomeipState *someip_state = (SomeipState *)vtx;
    return someip_state->de_state;
}

static int SomeipSetTxDetectState(void *vtx, DetectEngineState *de_state)
{
    SomeipState *someip_state = (SomeipState *)vtx;
    someip_state->de_state = de_state;
    return 0;
}

static AppLayerTxData *SomeipGetTxData(void *vtx)
{
    SomeipState *someip_state = (SomeipState *)vtx;
    return &someip_state->tx_data;
}

static uint16_t SomeipProbingParser(Flow *f,
                                    uint8_t direction,
                                    const uint8_t *input,
                                    uint32_t    input_len,
                                    uint8_t *rdir)
{
    if (input_len < sizeof(SomeipPdu))
        return ALPROTO_FAILED;

    return ALPROTO_SOMEIP;
}

void RegisterSomeipParsers(void)
{
    uint8_t flag = 0;
    const char *proto_name = "someip";

    if (AppLayerProtoDetectConfProtoDetectionEnabled("tcp", proto_name)) {
        AppLayerProtoDetectRegisterProtocol(ALPROTO_SOMEIP, proto_name);

        if (RunmodeIsUnittests()) {
            AppLayerProtoDetectPPRegister(IPPROTO_TCP,
                                          "30501",
                                          ALPROTO_SOMEIP,
                                          0, 3,
                                          STREAM_TOSERVER,
                                          SomeipProbingParser, NULL);
        } else {
            if (AppLayerProtoDetectPPParseConfPorts("tcp", IPPROTO_TCP,
                                                    proto_name, ALPROTO_SOMEIP,
                                                    0, 3,
                                                    SomeipProbingParser, NULL) == 0) {
                SCLogConfig("no someip config found, "
                            "enabling someip detection on port 30501(TCP).");
                AppLayerProtoDetectPPRegister(IPPROTO_TCP,
                                              "30501",
                                              ALPROTO_SOMEIP,
                                              0, 3,
                                              STREAM_TOSERVER,
                                              SomeipProbingParser, NULL);
            }
        }
        
        flag = 1;
    }
    
    if (AppLayerProtoDetectConfProtoDetectionEnabled("udp", proto_name)) {
        if (0 == flag)
            AppLayerProtoDetectRegisterProtocol(ALPROTO_SOMEIP, proto_name);

        if (RunmodeIsUnittests()) {
            AppLayerProtoDetectPPRegister(IPPROTO_UDP,
                                          "30501",
                                          ALPROTO_SOMEIP,
                                          0, 3,
                                          STREAM_TOSERVER,
                                          SomeipProbingParser, NULL);
        } else {
            if (AppLayerProtoDetectPPParseConfPorts("udp", IPPROTO_UDP,
                                                    proto_name, ALPROTO_SOMEIP,
                                                    0, 3,
                                                    SomeipProbingParser, NULL) == 0) {
                SCLogConfig("no someip config found, "
                            "enabling someip detection on port 30501(UDP).");
                AppLayerProtoDetectPPRegister(IPPROTO_UDP,
                                              "30501",
                                              ALPROTO_SOMEIP,
                                              0, 3,
                                              STREAM_TOSERVER,
                                              SomeipProbingParser, NULL);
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
        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_SOMEIP, STREAM_TOSERVER,
                                     SomeipParseClientRecord);

        AppLayerParserRegisterParser(IPPROTO_TCP, ALPROTO_SOMEIP, STREAM_TOCLIENT,
                                     SomeipParseServerRecord);

        //see ValidateParserProto()
        AppLayerParserRegisterStateFuncs(IPPROTO_TCP, ALPROTO_SOMEIP, SomeipStateAlloc, SomeipStateFree);
        AppLayerParserRegisterGetTx(IPPROTO_TCP, ALPROTO_SOMEIP, SomeipGetTx);
        AppLayerParserRegisterGetTxCnt(IPPROTO_TCP, ALPROTO_SOMEIP, SomeipGetTxCnt);
        AppLayerParserRegisterTxFreeFunc(IPPROTO_TCP, ALPROTO_SOMEIP, SomeipStateTransactionFree);
        AppLayerParserRegisterGetStateProgressFunc(IPPROTO_TCP, ALPROTO_SOMEIP, SomeipGetAlstateProgress);
        AppLayerParserRegisterDetectStateFuncs(IPPROTO_TCP, ALPROTO_SOMEIP,
                                               SomeipGetTxDetectState, SomeipSetTxDetectState);
        AppLayerParserRegisterTxDataFunc(IPPROTO_TCP, ALPROTO_SOMEIP, SomeipGetTxData);
    }

    if (AppLayerParserConfParserEnabled("udp", proto_name)) {
        AppLayerParserRegisterParser(IPPROTO_UDP, ALPROTO_SOMEIP, STREAM_TOSERVER,
                                     SomeipParseClientRecord);

        AppLayerParserRegisterParser(IPPROTO_UDP, ALPROTO_SOMEIP, STREAM_TOCLIENT,
                                     SomeipParseServerRecord);

        //see ValidateParserProto()
        AppLayerParserRegisterStateFuncs(IPPROTO_UDP, ALPROTO_SOMEIP, SomeipStateAlloc, SomeipStateFree);
        AppLayerParserRegisterGetTx(IPPROTO_UDP, ALPROTO_SOMEIP, SomeipGetTx);
        AppLayerParserRegisterGetTxCnt(IPPROTO_UDP, ALPROTO_SOMEIP, SomeipGetTxCnt);
        AppLayerParserRegisterTxFreeFunc(IPPROTO_UDP, ALPROTO_SOMEIP, SomeipStateTransactionFree);
        AppLayerParserRegisterGetStateProgressFunc(IPPROTO_UDP, ALPROTO_SOMEIP, SomeipGetAlstateProgress);
        AppLayerParserRegisterDetectStateFuncs(IPPROTO_UDP, ALPROTO_SOMEIP,
                                               SomeipGetTxDetectState, SomeipSetTxDetectState);
        AppLayerParserRegisterTxDataFunc(IPPROTO_UDP, ALPROTO_SOMEIP, SomeipGetTxData);

    }

    AppLayerParserRegisterParserAcceptableDataDirection(IPPROTO_TCP, ALPROTO_SOMEIP, STREAM_TOSERVER | STREAM_TOCLIENT);
    AppLayerParserRegisterParserAcceptableDataDirection(IPPROTO_UDP, ALPROTO_SOMEIP, STREAM_TOSERVER | STREAM_TOCLIENT);

    AppLayerParserRegisterGetStateProgressCompletionStatus(ALPROTO_SOMEIP,
                                                               SomeipGetAlstateProgressCompletionStatus);

}
