#include "audit-layer7.h"

AuditLayer7 g_audit_layer7[ALPROTO_MAX]; 

/* direction 0: to server  1: to client */
int AuditLayer7Proto(Flow *f, const int direction, const uint8_t *input, uint32_t input_len)
{
	if (NULL == f || f->alproto >= ALPROTO_MAX)
		return AUDIT_FAIL;

	if (g_audit_layer7[f->alproto])
		g_audit_layer7[f->alproto](f, direction, input, input_len);
	
	return AUDIT_SUCCESS;
}

int AuditLayer7Register(uint8_t proto, AuditLayer7 audit)
{
	if (proto >= ALPROTO_MAX)
		return AUDIT_FAIL;

	g_audit_layer7[proto] = audit;

	return AUDIT_SUCCESS;
}

extern int AuditSSLRegister(void);
extern int AuditFtpRegister(void);
extern int AuditSSHRegister(void);
extern int AuditHttpRegister(void);
extern int AuditDnsRegister(void);
extern int AuditNtpRegister(void);

void AuditLayer7Init(void)
{
	AuditSSLRegister();
	AuditFtpRegister();	
	AuditSSHRegister();
	AuditHttpRegister();
	AuditDnsRegister();
	AuditNtpRegister();
}
