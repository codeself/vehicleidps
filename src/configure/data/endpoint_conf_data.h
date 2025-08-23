#ifndef _ENDPOINT_CONF_DATA_H_
#define _ENDPOINT_CONF_DATA_H_

const char *endpoint_cfg_json = "\
{\
	\"remote_addr\":\"127.0.0.1\",\
	\"remote_port\":3344,\
	\"listen_addr\":\"127.0.0.1\",\
	\"listen_port\":8899,\
	\"heartbeat_max_times\":15,\
	\"heartbeat_interval\":60,\
	\"mem_max\":100,\
	\"cpu_max\":20,\
	\"run_log_max\":10,\
	\"run_log_path\":\"/data/vsendpoint/log/runlog/\",\
	\"run_log_file\":\"vs_run.log\",\
	\"offline_event_max\":10,\
	\"offline_event_expire\":180,\
	\"offline_event_path\":\"/data/vsendpoint/event/offline/\",\
	\"blk_rbps\":10,\
	\"blk_wbps\":10,\
	\"disk_part\":\"/dev/sda3\",\
	\"domain\":\"adas\",\
	\"control_unit\":\"tbox\",\
	\"compress\":0,\
	\"listen_use_ssl\":0,\
	\"nidps_rule_path\":\"/data/vsendpoint/rule/nidps/\",\
	\"hidps_rule_path\":\"/data/vsendpoint/rule/hidps/\",\
	\"sock_type\":1,\
	\"dev_unique_id\":\"aaaaaaaaaaaaaaaaa\"\
}";

#endif
