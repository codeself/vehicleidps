#define _GNU_SOURCE
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <limits.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/types.h>
#include <libgen.h>
#include <ctype.h>

#include "libaudit.h"
#include "vs_audit_ctl.h"
#include "auditctl-llist.h"

#ifndef AUDIT_MAX_KEY_LEN
#define AUDIT_MAX_KEY_LEN   256
#endif
#define UNUSE_RET           10
extern int audit_send(int fd, int type, const void *data, unsigned int size);
extern void audit_msg(int priority, const char *fmt, ...);
static int list_requested = 0, interpret = 0;
char key[AUDIT_MAX_KEY_LEN+1] = {0};
const char key_sep[2] = { AUDIT_KEY_SEPARATOR, 0 };
static unsigned int keylen = 0;
static int fd = -1;
static int add = AUDIT_FILTER_UNSET, del = AUDIT_FILTER_UNSET, action = -1;
static int exclude = 0;
static int multiple = 0;
static struct audit_rule_data *rule_new = NULL;

extern int _audit_permadded;
extern int _audit_archadded;
extern int _audit_syscalladded;
extern int _audit_exeadded;
extern int _audit_filterfsadded;
extern unsigned int _audit_elf;

extern int delete_all_rules(int fd);

static struct option long_opts[] =
{
#if HAVE_DECL_AUDIT_FEATURE_VERSION == 1
  {"loginuid-immutable", 0, NULL, 1},
#endif
#if HAVE_DECL_AUDIT_VERSION_BACKLOG_WAIT_TIME == 1 || \
    HAVE_DECL_AUDIT_STATUS_BACKLOG_WAIT_TIME == 1
  {"backlog_wait_time", 1, NULL, 2},
#endif
#if HAVE_DECL_AUDIT_STATUS_BACKLOG_WAIT_TIME_ACTUAL == 1
  {"reset_backlog_wait_time_actual", 0, NULL, 4},
#endif
  {"signal", 1, NULL, 5},
  {NULL, 0, NULL, 0}
};

enum {
    //deprecated
    AUDIT_CTL_DEPRECATED = -3,
    //success - no reply
    AUDIT_CTL_SUCCESS_NRP = -2,
    //error - no reply
    AUDIT_CTL_ERR_NRP = -1,
    //success - reply
    AUDIT_CTL_SUCCESS_RP = 0,
    //success - rule
    AUDIT_CTL_SUCCESS_RULE = 1,
};

/*================================ auditctl-llist.c ===============================*/
void vs_list_create(llist *l)
{
	l->head = NULL;
	l->cur = NULL;
	l->cnt = 0;
}

void list_first(llist *l)
{
	l->cur = l->head;
}

void list_last(llist *l)
{
        register lnode* node;
	
	if (l->head == NULL)
		return;

        node = l->head;
	while (node->next)
		node = node->next;
	l->cur = node;
}

lnode *list_next(llist *l)
{
	if (l->cur == NULL)
		return NULL;
	l->cur = l->cur->next;
	return l->cur;
}

void list_append(llist *l, struct audit_rule_data *r, size_t sz)
{
	lnode* newnode;

	newnode = malloc(sizeof(lnode));

	if (r) {
		void *rr = malloc(sz);
		if (rr) 
			memcpy(rr, r, sz);
		newnode->r = rr;
	} else
		newnode->r = NULL;

	newnode->size = sz;
	newnode->next = 0;

	// if we are at top, fix this up
	if (l->head == NULL)
		l->head = newnode;
	else	// Otherwise add pointer to newnode
		l->cur->next = newnode;

	// make newnode current
	l->cur = newnode;
	l->cnt++;
}

void vs_list_clear(llist* l)
{
	lnode* nextnode;
	register lnode* current;

	current = l->head;
	while (current) {
		nextnode=current->next;
		free(current->r);
		free(current);
		current=nextnode;
	}
	l->head = NULL;
	l->cur = NULL;
	l->cnt = 0;
}
/*================================ auditctl-llist.c =======================================*/


/*================================ auditctl-listing.c =====================================*/
int key_match(const struct audit_rule_data *r)
{
	unsigned int i;
	size_t boffset = 0;

	if (key[0] == 0)
		return 1;

	// At this point, we have a key
	for (i = 0; i < r->field_count; i++) {
		int field = r->fields[i] & ~AUDIT_OPERATORS;
		if (field == AUDIT_FILTERKEY) {
			char *keyptr;
			if (asprintf(&keyptr, "%.*s", r->values[i],
				     &r->buf[boffset]) < 0)
				keyptr = NULL;
			else if (strstr(keyptr, key)) {
				free(keyptr);
				return 1;
			}
			free(keyptr);
		}
		if (((field >= AUDIT_SUBJ_USER && field <= AUDIT_OBJ_LEV_HIGH)
                     && field != AUDIT_PPID) || field == AUDIT_WATCH ||
			field == AUDIT_DIR || field == AUDIT_FILTERKEY
		     || field == AUDIT_EXE) {
				boffset += r->values[i];
		}
	}
	return 0;
}
/*================================ auditctl-listing.c =====================================*/

/*================================ delete_all.c =====================================*/
/* Returns 0 for success and -1 for failure */
int delete_all_rules(int fd)
{
	int seq, i, rc;
	int timeout = 40; /* tenths of seconds */
	struct audit_reply rep;
	fd_set read_mask;
	llist l;
	lnode *n;

	/* list the rules */
	seq = audit_request_rules_list_data(fd);
	if (seq <= 0) 
		return -1;

	FD_ZERO(&read_mask);
	FD_SET(fd, &read_mask);
	vs_list_create(&l);

	for (i = 0; i < timeout; i++) {
		struct timeval t;

		t.tv_sec  = 0;
		t.tv_usec = 100000; /* .1 second */
		do {
			rc = select(fd+1, &read_mask, NULL, NULL, &t);
		} while (rc < 0 && errno == EINTR);
		// We'll try to read just in case
		rc = audit_get_reply(fd, &rep, GET_REPLY_NONBLOCKING, 0);
		if (rc > 0) {
			/* Reset timeout */
			i = 0;

			/* Don't make decisions based on wrong packet */
			if (rep.nlh->nlmsg_seq != seq)
				continue;

			/* If we get done or error, break out */
			if (rep.type == NLMSG_DONE)
				break;

			if (rep.type == NLMSG_ERROR && rep.error->error) {
				return -1;
			}

			/* If its not what we are expecting, keep looping */
			if (rep.type != AUDIT_LIST_RULES)
				continue;

			if (key_match(rep.ruledata))
				list_append(&l, rep.ruledata, 
					sizeof(struct audit_rule_data) +
					rep.ruledata->buflen);

		}
	}
	list_first(&l);
	n = l.cur;
	while (n) {
		/* Bounce it right back with delete */
		rc = audit_send(fd, AUDIT_DEL_RULE, n->r, n->size);
		if (rc < 0) {
			return -1;
		}
		n = list_next(&l);
	}
	vs_list_clear(&l);

	return 0;
}
/*================================ delete_all.c =====================================*/

static int audit_ctl_reset_vars(void)
{
	list_requested = 0;
	_audit_syscalladded = 0;
	_audit_permadded = 0;
	_audit_archadded = 0;
	_audit_exeadded = 0;
	_audit_filterfsadded = 0;
	_audit_elf = 0;
	add = AUDIT_FILTER_UNSET;
	del = AUDIT_FILTER_UNSET;
	action = -1;
	exclude = 0;
	multiple = 0;

    if (rule_new)
	    audit_rule_free_data(rule_new);

    rule_new = NULL;
	rule_new = audit_rule_create_data();
    if (NULL == rule_new)
        return AUDIT_CTL_FAIL;

	if (fd < 0)
		if ((fd = audit_open()) < 0)
			return AUDIT_CTL_FAIL;

    memset(key, 0, sizeof(key));
	
    return AUDIT_CTL_OK;
}

static int lookup_filter(const char *str, int *filter)
{
	*filter = audit_name_to_flag(str);
	if (*filter == AUDIT_FILTER_EXCLUDE)
		exclude = 1;
	if (*filter == -1)
		return 2;
	return 0;
}

static int lookup_action(const char *str, int *act)
{
	if (strcmp(str, "always") == 0)
		*act = AUDIT_ALWAYS;
	else if (strcmp(str, "never") == 0)
		*act = AUDIT_NEVER;
	else if (strcmp(str, "possible") == 0)
		return 1;
	else
		return 2;
	return 0;
}

/*
 * Returns 0 ok, 1 deprecated action, 2 rule error,
 * 3 multiple rule insert/delete
 */
static int audit_rule_setup(char *opt, int *filter, int *act)
{
	int rc;
	char *p;

	if (++multiple != 1)
		return 3;

	p = strchr(opt, ',');
	if (p == NULL || strchr(p+1, ','))
		return 2;
	*p = 0;

	/* Try opt both ways */
	if (lookup_action(opt, act) == 2) {
		rc = lookup_filter(opt, filter);
		if (rc != 0) {
			*p = ',';
			return rc;
		}
	}

	/* Repair the string */
	*p = ',';
	opt = p+1;

	/* If flags are empty, p+1 must be the filter */
	if (*filter == AUDIT_FILTER_UNSET)
		lookup_filter(opt, filter);
	else {
		rc = lookup_action(opt, act);
		if (rc != 0)
			return rc;
	}

	/* Make sure we set both */
	if (*filter == AUDIT_FILTER_UNSET || *act == -1)
		return 2;

	return 0;
}

static int parse_syscall(const char *optarg)
{
	int retval = 0;
	char *saved;

	if (strchr(optarg, ',')) {
		char *ptr, *tmp = strdup(optarg);
		if (tmp == NULL)
			return -1;
		ptr = strtok_r(tmp, ",", &saved);
		while (ptr) {
			retval = audit_rule_syscallbyname_data(rule_new, ptr);
			if (retval != 0) {
				if (retval == -1) {
					retval = -3; // error reported
				}
				break;
			}
			ptr = strtok_r(NULL, ",", &saved);
		}
		free(tmp);
		return retval;
	}

	return audit_rule_syscallbyname_data(rule_new, optarg);
}

static int check_rule_mismatch(int lineno, const char *option)
{
	struct audit_rule_data tmprule;
	unsigned int old_audit_elf = _audit_elf;
	int rc = 0;

	switch (_audit_elf)
	{
		case AUDIT_ARCH_X86_64:
			_audit_elf = AUDIT_ARCH_I386;
			break;
		case AUDIT_ARCH_PPC64:
			_audit_elf = AUDIT_ARCH_PPC;
			break;
		case AUDIT_ARCH_S390X:
			_audit_elf = AUDIT_ARCH_S390;
			break;
	}

	char *ptr, *saved, *tmp = strdup(option);
	if (tmp == NULL)
		return -1;
	ptr = strtok_r(tmp, ",", &saved);
	memset(&tmprule, 0, sizeof(struct audit_rule_data));
	while (ptr) {
		audit_rule_syscallbyname_data(&tmprule, ptr);
		ptr = strtok_r(NULL, ",", &saved);
	}
	if (memcmp(tmprule.mask, rule_new->mask, AUDIT_BITMASK_SIZE))
		rc = 1;
	free(tmp);

	_audit_elf = old_audit_elf;
	if (rc) {
	}
	return 0;
}

/*
 * This function will check the path before accepting it. It returns
 * 1 on error and 0 on success.
 */
static int check_path(const char *path)
{
	char *ptr, *base;
	size_t nlen;
	size_t plen = strlen(path);
	if (plen >= PATH_MAX) {
		return 1;
	}
	if (path[0] != '/') {
		return 1;
	}
	ptr = strdup(path);
	base = basename(ptr);
	nlen = strlen(base);
	free(ptr);
	if (nlen > NAME_MAX) {
		return 1;
	}

	return 0;
}


/*
 * Setup a watch permissions.
 * Returns a 1 on success & -1 on failure.
 */
static int audit_setup_perms(struct audit_rule_data *rule, const char *opt)
{
	unsigned int i, len, val = 0;

	len = strlen(opt);
	if (len > 4) {
		audit_msg(LOG_ERR, "permission %s is too long", opt);
		return -1;
	}

	for (i = 0; i < len; i++) {
		switch (tolower(opt[i])) {
			case 'r':
				val |= AUDIT_PERM_READ;
				break;
			case 'w':
				val |= AUDIT_PERM_WRITE;
				break;
			case 'x':
				val |= AUDIT_PERM_EXEC;
				break;
			case 'a':
				val |= AUDIT_PERM_ATTR;
				break;
			default:
				audit_msg(LOG_ERR,
					"Permission %c isn't supported",
					opt[i]);
				return -1;
		}
	}

	if (audit_update_watch_perms(rule_new, val) == 0) {
		_audit_permadded = 1;
		return 1;
	}
	return -1;
}

/*
 * Setup a watch.  The "name" of the watch in userspace will be the <path> to
 * the watch.  When this potential watch reaches the kernel, it will resolve
 * down to <name> (of terminating file or directory). 
 * Returns a 1 on success & -1 on failure.
 */
static int audit_setup_watch_name(struct audit_rule_data **rulep, char *path)
{
	int type = AUDIT_WATCH;
	size_t len;
	struct stat buf;

	if (check_path(path))
		return -1;

	// Trim trailing '/' should they exist
	len = strlen(path);
	if (len > 2 && path[len-1] == '/') {
		while (path[len-1] == '/' && len > 1) {
			path[len-1] = 0;
			len--;
		}
	}
	if (stat(path, &buf) == 0) {
		if (S_ISDIR(buf.st_mode))
			type = AUDIT_DIR;
	}
	/* FIXME: might want to check to see that rule is empty */
	if (audit_add_watch_dir(type, rulep, path)) 
		return -1;

	return 1;
}

static int equiv_parse(char *optarg, char **mp, char **sub)
{
	char *ptr = strchr(optarg, ',');
	if (ptr == NULL)
		return -1;	// no comma
	*ptr = 0;
	ptr++;
	if (*ptr == 0)
		return -1;	// ends with comma
	*mp = optarg;
	*sub = ptr;
	if (strchr(*sub, ','))
		return -1;	// too many commas
	return 0;
}

static int audit_ctl_setopt(int count, int lineno, char *vars[])
{
	uint32_t rate;
	uint32_t limit;
    int c, lidx = 0;
    int retval = 0, rc;
	int flags = AUDIT_FILTER_UNSET;

    optind = 0;
    opterr = 0;
    key[0] = 0;
    keylen = AUDIT_MAX_KEY_LEN;

    while ((retval >= 0) && (c = getopt_long(count, vars,
			"icDtC:e:f:r:b:a:A:d:S:F:w:W:k:p:q:",
			long_opts, &lidx)) != EOF) {
	    flags = AUDIT_FILTER_UNSET;

	    rc = UNUSE_RET;
        switch (c) {
    	case 'i':
		    retval = AUDIT_CTL_SUCCESS_NRP;
		    break;
	    case 'c':
		    retval = AUDIT_CTL_SUCCESS_NRP;
		    break;
        case 'e':
		    if (optarg && ((strcmp(optarg, "0") == 0) ||
		    		(strcmp(optarg, "1") == 0) ||
		    		(strcmp(optarg, "2") == 0))) {
		    	if (audit_set_enabled(fd, strtoul(optarg,NULL,0)) > 0)
		    		audit_request_status(fd);
		    	else
		    		retval = AUDIT_CTL_ERR_NRP;
		    } else {
		    	retval = AUDIT_CTL_ERR_NRP;
		    }
		    break;
        case 'f':
		    if (optarg && ((strcmp(optarg, "0") == 0) ||
		    		(strcmp(optarg, "1") == 0) ||
		    		(strcmp(optarg, "2") == 0))) {
		    	if (audit_set_failure(fd, strtoul(optarg,NULL,0)) <= 0)
		    	    return AUDIT_CTL_ERR_NRP;
		    } else {
		    	retval = AUDIT_CTL_ERR_NRP;
		    }
		    break;
        case 'r':
		    if (optarg && isdigit(optarg[0])) { 
		    	errno = 0;
		    	rate = strtoul(optarg,NULL,0);
		    	if (errno)
		    		return AUDIT_CTL_ERR_NRP;
		    	
                if (audit_set_rate_limit(fd, rate) <= 0)
		    		return AUDIT_CTL_ERR_NRP;
		    } else {
		    	retval = AUDIT_CTL_ERR_NRP;
		    }
		    break;
        case 'b':
		    if (optarg && isdigit(optarg[0])) {
		    	errno = 0;
		    	limit = strtoul(optarg,NULL,0);
		    	if (errno)
		    		return AUDIT_CTL_ERR_NRP;

		    	if (audit_set_backlog_limit(fd, limit) <= 0)
		    		return AUDIT_CTL_ERR_NRP;
		    } else {
		    	retval = AUDIT_CTL_ERR_NRP;
		    }
		    break;
        case 'a':
		    if (strstr(optarg, "task") && _audit_syscalladded) {
		    	retval = AUDIT_CTL_ERR_NRP;
		    } else {
		    	rc = audit_rule_setup(optarg, &add, &action);
		    	if (rc == 3) {
		    		retval = AUDIT_CTL_ERR_NRP;
		    	} else if (rc == 2) {
		    	    retval = AUDIT_CTL_ERR_NRP;
		    	} else if (rc == 1) {
		    		return AUDIT_CTL_DEPRECATED; /* deprecated - eat it */
		    	} else
		    		retval = AUDIT_CTL_SUCCESS_RULE; /* success - please send */
		    }
		    break;
        case 'A': 
		    if (strstr(optarg, "task") && _audit_syscalladded) {
		    	retval = AUDIT_CTL_ERR_NRP;
		    } else {
		    	rc = audit_rule_setup(optarg, &add, &action);
		    	if (rc == 3) {
		    		retval = AUDIT_CTL_ERR_NRP;
		    	} else if (rc == 2) {
		    		retval = AUDIT_CTL_ERR_NRP;
		    	} else if (rc == 1) {
		    		return AUDIT_CTL_DEPRECATED; /* deprecated - eat it */
		    	} else {
		    		add |= AUDIT_FILTER_PREPEND;
		    		retval = AUDIT_CTL_SUCCESS_RULE; /* success - please send */
		    	}
		    }
		    break;
        case 'd': 
		    rc = audit_rule_setup(optarg, &del, &action);
		    if (rc == 3) {
		    	retval = AUDIT_CTL_ERR_NRP;
		    } else if (rc == 2) {
		    	retval = AUDIT_CTL_ERR_NRP;
		    } else if (rc == 1) {
		    	return AUDIT_CTL_DEPRECATED; /* deprecated - eat it */
		    } else
		    	retval = AUDIT_CTL_SUCCESS_RULE; /* success - please send */
		    break;
        case 'S': {
		    int unknown_arch = !_audit_elf;
#ifdef WITH_IO_URING
		    if (((add & (AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) ==
		    		AUDIT_FILTER_URING_EXIT || (del &
		    		(AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) ==
		    		AUDIT_FILTER_URING_EXIT)) {
		    	// Do io_uring op
		    	rc = parse_io_uring(optarg);
		    	switch (rc)
		    	{
		    		case 0:
		    			_audit_syscalladded = 1;
		    			retval = AUDIT_CTL_SUCCESS_RULE; /* success - please send */
		    			break;
		    		case -1:
		    		retval = AUDIT_CTL_ERR_NRP;
		    		break;
		    	}
		    	break;
		    }
#endif
		    /* Do some checking to make sure that we are not adding a
		     * syscall rule to a list that does not make sense. */
		    if (((add & (AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) ==
		    		AUDIT_FILTER_TASK || (del & 
		    		(AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) == 
		    		AUDIT_FILTER_TASK)) {
		    	return AUDIT_CTL_ERR_NRP;
		    } else if (((add & (AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) ==
		    		AUDIT_FILTER_USER || (del &
		    		(AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) ==
		    		AUDIT_FILTER_USER)) {
		    	return AUDIT_CTL_ERR_NRP;
		    } else if (((add & (AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) ==
		    		AUDIT_FILTER_FS || (del &
		    		(AUDIT_FILTER_MASK|AUDIT_FILTER_UNSET)) ==
		    		AUDIT_FILTER_FS)) {
		    	return AUDIT_CTL_ERR_NRP;
		    } else if (exclude) {
		    	return -1;
		    } else {
		    	if (unknown_arch) {
		    		int machine;
		    		unsigned int elf;
		    		machine = audit_detect_machine();
		    		if (machine < 0) {
		    			return AUDIT_CTL_ERR_NRP;
		    		}
		    		elf = audit_machine_to_elf(machine);
                                    if (elf == 0) {
		    			return AUDIT_CTL_ERR_NRP;
		    		}
		    		_audit_elf = elf;
		    	}
		    }
		    rc = parse_syscall(optarg);
		    switch (rc)
		    {
		    	case 0:
		    		_audit_syscalladded = 1;
		    		if (unknown_arch && add != AUDIT_FILTER_UNSET)
		    			if (check_rule_mismatch(lineno, optarg) == -1)
		    				retval = AUDIT_CTL_ERR_NRP;
		    		break;
		    	case -1:
		    		retval = AUDIT_CTL_ERR_NRP;
		    		break;
		    	case -2:
		    		retval = AUDIT_CTL_ERR_NRP;
		    		break;
		    	case -3: // Error reported - do nothing here
		    		retval = AUDIT_CTL_ERR_NRP;
		    		break;
		    }}
		    break;
        case 'F':
		    if (add != AUDIT_FILTER_UNSET)
		    	flags = add & AUDIT_FILTER_MASK;
		    else if (del != AUDIT_FILTER_UNSET)
		    	flags = del & AUDIT_FILTER_MASK;
		    // if the field is arch & there is a -t option...we 
		    // can allow it
		    else if ((optind >= count) || (strstr(optarg, "arch=") == NULL)
		    		 || (strcmp(vars[optind], "-t") != 0)) {
		    	retval = AUDIT_CTL_ERR_NRP;
		    	break;
		    }

		    // Keys need to get handled differently
		    if (strncmp(optarg, "key=", 4) == 0) {
		    	optarg += 4;
		    	goto process_keys;
		    }
		    rc = audit_rule_fieldpair_data(&rule_new,optarg,flags);
		    if (rc != 0) {
		    	audit_number_to_errmsg(rc, optarg);
		    	retval = AUDIT_CTL_ERR_NRP;
		    } else {
		    	if (rule_new->fields[rule_new->field_count-1] ==
		    				AUDIT_PERM)
		    		_audit_permadded = 1;
		    	if (rule_new->fields[rule_new->field_count-1] ==
		    				AUDIT_EXE) 
		    		_audit_exeadded = 1;
		    }

		    break;
	    case 'C':
	    	if (add != AUDIT_FILTER_UNSET)
	    		flags = add & AUDIT_FILTER_MASK;
	    	else if (del != AUDIT_FILTER_UNSET)
	    		flags = del & AUDIT_FILTER_MASK;

	    	rc = audit_rule_interfield_comp_data(&rule_new, optarg, flags);
	    	if (rc != 0) {
	    		audit_number_to_errmsg(rc, optarg);
	    		retval = AUDIT_CTL_ERR_NRP;
	    	} else {
	    		if (rule_new->fields[rule_new->field_count - 1] ==
	    		    AUDIT_PERM)
	    			_audit_permadded = 1;
	    	}
	    	break;
	    case 'D':
	    	if (count > 4 || count == 3) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    		break;
	    	}
	    	if (count == 4) {
	    		if (strcmp(vars[optind], "-k") == 0) {
	    			strncat(key, vars[3], keylen);
	    			count -= 2;
	    		} else {
	    			retval = AUDIT_CTL_ERR_NRP;
	    			break;
	    		}
	    	}
	    	retval = delete_all_rules(fd);
	    	if (retval == 0) {
	    		key[0] = 0;
	    		retval = AUDIT_CTL_SUCCESS_NRP;
	    	}
	    	break;
	    case 'w':
	    	if (add != AUDIT_FILTER_UNSET ||
	    		del != AUDIT_FILTER_UNSET) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    	} else if (optarg) {
	    		add = AUDIT_FILTER_EXIT;
	    		action = AUDIT_ALWAYS;
	    		_audit_syscalladded = 1;
	    		retval = audit_setup_watch_name(&rule_new, optarg);
	    	} else {
	    		retval = AUDIT_CTL_ERR_NRP;
	    	}
	    	break;
	    case 'W':
	    	if (optarg) { 
	    		del = AUDIT_FILTER_EXIT;
	    		action = AUDIT_ALWAYS;
	    		_audit_syscalladded = 1;
	    		retval = audit_setup_watch_name(&rule_new, optarg);
	    	} else {
	    		retval = AUDIT_CTL_ERR_NRP;
	    	}
	    	break;
	    case 'k':
	    	if (!(_audit_syscalladded || _audit_permadded ||
	    	      _audit_exeadded ||
	    	      _audit_filterfsadded) ||
	    	    (add==AUDIT_FILTER_UNSET && del==AUDIT_FILTER_UNSET)) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    		break;
	    	} else if (!optarg) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    		break;
	    	}
process_keys:
		    if ((strlen(optarg)+strlen(key)+(!!key[0])) >
		    					AUDIT_MAX_KEY_LEN) {
		    	retval = AUDIT_CTL_ERR_NRP;
		    } else {
		    	if (strchr(optarg, AUDIT_KEY_SEPARATOR))
		    	if (key[0]) { // Add the separator if we need to
		    		strcat(key, key_sep);
		    		keylen--;
		    	}
		    	strncat(key, optarg, keylen);
		    	keylen = AUDIT_MAX_KEY_LEN - strlen(key);
		    }
		    break;
	    case 'p':
	    	if (add == AUDIT_FILTER_UNSET && del == AUDIT_FILTER_UNSET) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    	} else if (!optarg) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    	} else 
	    		retval = audit_setup_perms(rule_new, optarg);
	    	break;
        case 'q':
	    	if (_audit_syscalladded) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    	} else {
	    		char *mp, *sub;
	    		retval = equiv_parse(optarg, &mp, &sub);
	    		if (retval < 0) {
	    			retval = AUDIT_CTL_ERR_NRP;
	    		} else {
	    			retval = audit_make_equivalent(fd, mp, sub);
	    			if (retval <= 0) {
	    				retval = AUDIT_CTL_ERR_NRP;
	    			} else
	    				return AUDIT_CTL_SUCCESS_NRP; // success - no reply needed
	    		}
	    	}
	    	break;
        case 't':
	    	retval = audit_trim_subtrees(fd);
	    	if (retval <= 0)
	    		retval = AUDIT_CTL_ERR_NRP;
	    	else
	    		return AUDIT_CTL_SUCCESS_NRP;  // success - no reply for this
	    	break;
	    
        // Now the long options
	    case 1:
	    	retval = audit_set_loginuid_immutable(fd);
	    	if (retval <= 0)
	    		retval = AUDIT_CTL_ERR_NRP;
	    	else
	    		return AUDIT_CTL_SUCCESS_NRP;  // success - no reply for this
	    	break;
	    case 2:
#if HAVE_DECL_AUDIT_VERSION_BACKLOG_WAIT_TIME == 1 || \
    HAVE_DECL_AUDIT_STATUS_BACKLOG_WAIT_TIME == 1
		    if (optarg && isdigit(optarg[0])) {
		    	uint32_t bwt;
		    	errno = 0;
		    	bwt = strtoul(optarg,NULL,0);
		    	if (errno) {
		    		return AUDIT_CTL_ERR_NRP;
		    	}
		    	if (audit_set_backlog_wait_time(fd, bwt) <= 0)
		    		return AUDIT_CTL_ERR_NRP;
		    } else {
		    	retval = AUDIT_CTL_ERR_NRP;
		    }
#else
		    retval = AUDIT_CTL_ERR_NRP;
#endif
		    break;
	    case 4:
#if HAVE_DECL_AUDIT_STATUS_BACKLOG_WAIT_TIME_ACTUAL == 1
		    if ((rc = audit_reset_backlog_wait_time_actual(fd)) >= 0) {
		    	return AUDIT_CTL_SUCCESS_NRP;
		    } else {
		    	retval = AUDIT_CTL_ERR_NRP;
		    }
#else
		retval = AUDIT_CTL_ERR_NRP;
#endif
		break;
        default: {
		    char *bad_opt;
		    if (optind >= 2)
		    	bad_opt = vars[optind -1];
		    else
		    	bad_opt = " ";
		    
            retval = AUDIT_CTL_ERR_NRP;
		    break;
        }
        }//switch
    }
 
    /* catch extra args or errors where the user types "- s" */
    if (optind == 1)
	    retval = AUDIT_CTL_ERR_NRP;
    else if ((optind < count) && (retval != AUDIT_CTL_ERR_NRP)) {
	    retval = AUDIT_CTL_ERR_NRP;
    }

    /* See if we were adding a key */
    if (key[0] && list_requested == 0) {
	    int flags = 0;
	    char *cmd=NULL;

	    /* Get the flag */
	    if (add != AUDIT_FILTER_UNSET)
	    	flags = add & AUDIT_FILTER_MASK;
	    else if (del != AUDIT_FILTER_UNSET)
	    	flags = del & AUDIT_FILTER_MASK;

	    /* Build the command */
	    if (asprintf(&cmd, "key=%s", key) < 0) {
	    	cmd = NULL;
	    	retval = AUDIT_CTL_ERR_NRP;
	    } else {
	    	/* Add this to the rule */
	    	int ret = audit_rule_fieldpair_data(&rule_new, cmd, flags);
	    	if (ret != 0) {
	    		retval = AUDIT_CTL_ERR_NRP;
	    	}
	    	free(cmd);
	    }
    }
   
    return retval;
}

/*
 * This function is called after setopt to handle the return code.
 * On entry, status = 0 means just get the reply. Greater than 0 means we
 * are adding or deleting a rule or watch. -1 means an error occurred.
 * -2 means everything is OK and no reply needed. Even if there's an 
 * error, we need to call this routine to close up the audit fd.
 * The return code from this function is 0 success and -1 error.
 */
static int handle_request(int status)
{
	if (status == 0) {
        if (_audit_syscalladded)
			return -1;
	
    } else if (status == -2) {
		status = 0;  // report success
 
	} else if (status > 0) {
		int rc;
		if (add != AUDIT_FILTER_UNSET) {
			// if !task add syscall any if not specified
			if ((add & AUDIT_FILTER_MASK) != AUDIT_FILTER_TASK && 
					_audit_syscalladded != 1) {
					audit_rule_syscallbyname_data(
							rule_new, "all");
			}
			
            set_aumessage_mode(MSG_QUIET, DBG_NO);
			rc = audit_add_rule_data(fd, rule_new, add, action);
			set_aumessage_mode(MSG_STDERR, DBG_NO);

			/* Retry for legacy kernels */
			if (rc < 0) {
				if (errno == EINVAL &&
				rule_new->fields[0] == AUDIT_DIR) {
					rule_new->fields[0] = AUDIT_WATCH;
					rc = audit_add_rule_data(fd, rule_new,
							add, action);
				} else {
                    //!!!!!!send add rule err to SOC
				}
			}
		}
		else if (del != AUDIT_FILTER_UNSET) {
			if ((del & AUDIT_FILTER_MASK) != AUDIT_FILTER_TASK && 
					_audit_syscalladded != 1) {
					audit_rule_syscallbyname_data(
							rule_new, "all");
			}

			set_aumessage_mode(MSG_QUIET, DBG_NO);
			rc = audit_delete_rule_data(fd, rule_new, del, action);
			set_aumessage_mode(MSG_STDERR, DBG_NO);
			
            /* Retry for legacy kernels */
			if (rc < 0) {
				if (errno == EINVAL &&
					rule_new->fields[0] == AUDIT_DIR) {
					rule_new->fields[0] = AUDIT_WATCH;
					rc = audit_delete_rule_data(fd,rule_new,
								del, action);
				} else {
                //!!!!!!send delete rule err to SOC
				}
			}
		} else {
            //!!!!!!send rule format err to SOC
		}

		if (rc <= 0)
			status = -1;
		else
			status = 0;
	} else
		status = -1;

	fd = -1;

	return status;
}

int vs_audit_rule_process(int argc, char *argv[])
{
    int ret = 0;

    if (audit_ctl_reset_vars())
        return AUDIT_CTL_FAIL;

    ret = audit_ctl_setopt(argc, 0, argv);
    handle_request(ret);
    
	audit_close(fd);

    return AUDIT_CTL_OK;
}	
