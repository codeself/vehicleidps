#ifndef _APP_LAYER_DOIP_
#define _APP_LAYER_DOIP_

#include "app-layer-protos.h"
#include "app-layer-parser.h"
#include "decode-events.h"
#include "queue.h"
#include "flow.h"

typedef struct DoipTransaction_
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

    TAILQ_ENTRY(DoipTransaction) next;

} DoipTransaction;

typedef struct DoipPdu_ {
    uint8_t protocol_ver;
    uint8_t inverse_protocol_ver;
    uint8_t payload_type[2];
    uint8_t payload_len[4];
} DoipPdu;

typedef struct DoipState_ {
    Flow *f;
    AppLayerTxData tx_data;

    DetectEngineState *de_state;

    DoipPdu pdu;

    uint16_t state;

} DoipState;

void RegisterDoipParsers(void);

#endif
