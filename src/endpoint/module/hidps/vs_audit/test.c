#include <stdlib.h>
#include <stdio.h>
#include <string.h>

extern int vs_audit_rule_process(int argc, char *argv[]);

int main (int argc, char *argv[])
{
    int argc1 = 0;
    int argc2 = 0;

    char *argv1[] = {"auditctl", "-w", "/etc/passwd", "-p", "rwax"};
    char *argv2[] = {};

    vs_audit_rule_process(5, argv1); 

    return 0;
}
