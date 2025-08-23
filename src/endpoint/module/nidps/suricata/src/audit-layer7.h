#ifndef _AUDIT_LAYER7_H_
#define _AUDIT_LAYER7_H_

#include "suricata-common.h"
#include "flow.h"

#define AUDIT_SUCCESS	0
#define AUDIT_FAIL		1

/*5 min */
#define AUDIT_LAYER7_SEND_INTERVAL	300	

typedef int (*AuditLayer7)(Flow *f, const int direction, const uint8_t *input, uint32_t input_len);

int AuditLayer7Proto(Flow *f, const int direction, const uint8_t *input, uint32_t input_len);
int AuditLayer7Register(uint8_t proto, AuditLayer7 audit);
void AuditLayer7Init(void);

#endif
