#ifndef _APP_LAYER_SOMEIP_
#define _APP_LAYER_SOMEIP_

#include "app-layer-protos.h"
#include "app-layer-parser.h"
#include "decode-events.h"
#include "queue.h"
#include "flow.h"

typedef struct SomeipTransaction_
{
    /** Internal transaction ID. */
    uint64_t tx_id;

    /** Application layer events that occurred
     *  while parsing this transaction. */
    AppLayerDecoderEvents *decoder_events;

    uint8_t *request_buffer;
    uint32_t request_buffer_len;

    uint8_t *response_buffer;
    uint32_t response_buffer_len;

    uint8_t response_done; /*<< Flag to be set when the response is
                            * seen. */

    DetectEngineState *de_state;

    AppLayerTxData tx_data;

    TAILQ_ENTRY(SomeipTransaction) next;

} SomeipTransaction;

typedef struct SomeipPdu_ {
    uint8_t service_id[2];
    uint8_t method_id[2];
    uint8_t payload_len[4];
    uint8_t client_id[2];
    uint8_t session_id[2];
    uint8_t protocol_ver;
    uint8_t interface_ver;
    uint8_t message_type;
} SomeipPdu;

typedef struct SomeipState_ {
    Flow *f;
    AppLayerTxData tx_data;

    DetectEngineState *de_state;

    SomeipPdu pdu;

    uint16_t state;

} SomeipState;

void RegisterSomeipParsers(void);

#endif
