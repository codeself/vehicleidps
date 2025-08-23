/* Copyright (C) 2007-2020 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * \author Anoop Saldanha <anoopsaldanha@gmail.com>
 *
 * Implements the fast_pattern keyword
 */

#include "suricata-common.h"
#include "detect.h"
#include "flow.h"
#include "detect-content.h"
#include "detect-parse.h"
#include "detect-engine.h"
#include "detect-engine-mpm.h"
#include "detect-fast-pattern.h"

#include "util-error.h"
#include "util-byte.h"
#include "util-debug.h"
#include "util-unittest.h"
#include "util-unittest-helper.h"

#include "app-layer-whitelist.h"

static int DetectAppLayerWhitelistSetup(DetectEngineCtx *, Signature *, const char *);

/**
 * \brief Registration function for fast_pattern keyword
 */
void DetectWhitelistPatternRegister(void);
void DetectWhitelistPatternRegister(void)
{
    sigmatch_table[DETECT_APP_LAYER_WHITELIST].name = "app-layer-whitelist";
    sigmatch_table[DETECT_APP_LAYER_WHITELIST].desc = "app layer whitelist";
    sigmatch_table[DETECT_APP_LAYER_WHITELIST].url = "vs";
    sigmatch_table[DETECT_APP_LAYER_WHITELIST].Match = NULL;
    sigmatch_table[DETECT_APP_LAYER_WHITELIST].Setup = DetectAppLayerWhitelistSetup;
    sigmatch_table[DETECT_APP_LAYER_WHITELIST].Free  = NULL;
#if 0
#ifdef UNITTESTS
    sigmatch_table[DETECT_FAST_PATTERN].RegisterTests = DetectFastPatternRegisterTests;
#endif
#endif
    sigmatch_table[DETECT_APP_LAYER_WHITELIST].flags |= SIGMATCH_NOOPT;
}


/**
 *
 * \param de_ctx   Pointer to the Detection Engine Context.
 * \param s        Pointer to the Signature to which the current keyword belongs.
 * \param arg      May hold an argument
 *
 * detect-parse.c
 *   int SigParse {
 *
 *       SigParseOptions() call DetectAppLayerWhitelistSetup()
 *   }
 *
 *
 * \retval  0 On success.
 * \retval -1 On failure.
 */
static int DetectAppLayerWhitelistSetup(DetectEngineCtx *de_ctx, Signature *s, const char *arg)
{
	if (NULL == de_ctx || NULL == s)
		return -1;

	if (s->alproto >= ALPROTO_MAX)
		return -1;
	
	de_ctx->app_whitelist_have_rule[s->alproto] = 1;

	s->whitelist_sig = 1;

	return 0;
}
