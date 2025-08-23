#include <string.h>

#include "comm.h"
#include "cfg_parse.h"
#include "dev_unique_id.h"

struct dev_unique_id dev_uid;

char vs_dev_uid_init(void)
{
#if VS_DEV_UID_USE_CFG
	struct vs_ep_cfg *cfg = vs_ep_cfg_get();

	if (NULL == cfg)
		return VS_ERR;

	memcpy((void *)(dev_uid.id), (const void *)(cfg->dev_uid), DEV_UNIQUE_ID_LEN);
#endif

	//third-part so, get uid
	return VS_OK;
}

struct dev_unique_id* vs_get_dev_uid(void)
{
	return &dev_uid;
}
