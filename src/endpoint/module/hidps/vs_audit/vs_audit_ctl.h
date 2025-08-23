#ifndef _AUDIT_CTL_H
#define _AUDIT_CTL_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AUDIT_CTL_OK    0
#define AUDIT_CTL_ERR   (-1)
#define AUDIT_CTL_FAIL  1

int vs_audit_rule_process(int argc, char *argv[]);

#endif

