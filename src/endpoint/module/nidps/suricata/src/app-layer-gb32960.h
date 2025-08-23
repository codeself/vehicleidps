#ifndef _APP_LAYER_GB32960_
#define _APP_LAYER_GB32960_

#include "app-layer-protos.h"
#include "app-layer-parser.h"
#include "decode-events.h"
#include "queue.h"
#include "flow.h"

typedef struct Gb32960Transaction_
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

    TAILQ_ENTRY(Gb32960Transaction) next;

} Gb32960Transaction;

typedef struct Gb32960Hdr_ {
    uint8_t start_ch[2];
    uint8_t cmd[2];
    uint8_t uuid[17];
    uint8_t cipher_mode;
    uint8_t data_len[2];
} Gb32960Hdr;

typedef struct Gb32960State_ {
    Flow *f;
    AppLayerTxData tx_data;

    DetectEngineState *de_state;

    Gb32960Hdr hdr;

    uint16_t state;

} Gb32960State;

void RegisterGb32960Parsers(void);

#endif
