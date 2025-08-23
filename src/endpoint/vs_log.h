#ifndef _LOG_H_
#define _LOG_H_

#define VS_LOG_EMERG    1U  /**< System is unusable.               */
#define VS_LOG_ALERT    2U  /**< Action must be taken immediately. */
#define VS_LOG_CRIT     3U  /**< Critical conditions.              */
#define VS_LOG_ERR      4U  /**< Error conditions.                 */
#define VS_LOG_WARNING  5U  /**< Warning conditions.               */
#define VS_LOG_NOTICE   6U  /**< Normal but significant condition. */
#define VS_LOG_INFO     7U  /**< Informational.                    */
#define VS_LOG_DEBUG    8U  /**< Debug-level messages.             */

int log_init(void);
void vs_log(int level, const char *format, ...);

#endif
