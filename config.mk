HEADER_FILE = $(BUILD_INC_DIR)/comm.h

VS_VERSION ?= V100R001C000B001

#Maximum length of an server address(ip/domain)
VS_SERVER_MAX_LEN = 256

#Maximum length of an L4 port (string)
VS_PORT_MAX_LEN = 6

#Maximum length of an dir path
VS_PATH_MAX_LEN = 256

#Maximum filename length
VS_FILE_NAME_MAX_LEN ?= 64

#Maximum length of a component name
VS_CPT_MAX_LEN = 64

#Maximum length of the socket receive buffer(byte)
VS_SK_RCV_MAX_LEN ?= 65536

#rule max size(byte)
VS_RULE_MAX_SIZE ?= 1024

#cfg file max size(byte)
VS_EP_CFG_FILE_MAX_SIZE ?= (512*1024)

#bin log file max size
VS_EP_LOG_FILE_MAX_SIZE ?= (2*1024*1024)

#rule cmd max
VS_CMD_MAX = 15

#rule tag max
VS_TAG_MAX = 31

#endpoint bin name
VS_ED_BIN_NAME ?= vsendpoint

VS_HIDPS_ENABLE ?= 0

VS_NIDPS_ENABLE ?= 0

VS_TLS_OPENSSL ?= 0

VS_DEV_UID_USE_CFG ?= 0

VS_NIDPS_BLUETOOTH_ENABLE ?= 0

VS_NIDPS_NFC_ENABLE ?= 0

export VS_ED_BIN_NAME

headerfile:
	@echo "" > $(HEADER_FILE) 
	@echo "#ifndef _COMM_H_" >> $(HEADER_FILE) 
	@echo "#define _COMM_H_" >> $(HEADER_FILE)
	@echo "" >> $(HEADER_FILE)
	@echo "#define VS_SERVER_MAX_LEN			$(VS_SERVER_MAX_LEN)" >> $(HEADER_FILE)
	@echo "#define VS_PORT_MAX_LEN				$(VS_PORT_MAX_LEN)" >> $(HEADER_FILE)
	@echo "#define VS_PATH_MAX_LEN				$(VS_PATH_MAX_LEN)" >> $(HEADER_FILE)
	@echo "#define VS_FILE_NAME_MAX_LEN			$(VS_FILE_NAME_MAX_LEN)" >> $(HEADER_FILE)
	@echo "#define VS_CPT_MAX_LEN				$(VS_CPT_MAX_LEN)" >> $(HEADER_FILE)
	@echo "#define VS_SK_RCV_MAX_LEN			$(VS_SK_RCV_MAX_LEN)" >> $(HEADER_FILE)
	@echo "#define VS_RULE_MAX_SIZE				$(VS_RULE_MAX_SIZE)" >> $(HEADER_FILE)
	@echo "#define VS_EP_CFG_FILE_MAX_SIZE		$(VS_EP_CFG_FILE_MAX_SIZE)" >> $(HEADER_FILE)
	@echo "#define VS_EP_LOG_FILE_MAX_SIZE		$(VS_EP_LOG_FILE_MAX_SIZE)" >> $(HEADER_FILE)
	@echo "#define VS_CMD_MAX					$(VS_CMD_MAX)" >> $(HEADER_FILE)
	@echo "#define VS_TAG_MAX					$(VS_TAG_MAX)" >> $(HEADER_FILE)
	@echo "#define VS_ED_BIN_NAME				\"$(VS_ED_BIN_NAME)\"" >> $(HEADER_FILE)
	@echo "#define VS_VERSION					\"$(VS_VERSION)\"" >> $(HEADER_FILE)
	@echo "#define VS_HIDPS_ENABLE				$(VS_HIDPS_ENABLE)" >> $(HEADER_FILE)
	@echo "#define VS_NIDPS_ENABLE				$(VS_NIDPS_ENABLE)" >> $(HEADER_FILE)
	@echo "#define VS_TLS_OPENSSL				$(VS_TLS_OPENSSL)" >> $(HEADER_FILE)
	@echo "#define VS_DEV_UID_USE_CFG			$(VS_DEV_UID_USE_CFG)" >> $(HEADER_FILE)
	@echo "#define VS_NIDPS_BLUETOOTH_ENABLE	$(VS_NIDPS_BLUETOOTH_ENABLE)" >> $(HEADER_FILE)
	@echo "#define VS_NIDPS_NFC_ENABLE			$(VS_NIDPS_NFC_ENABLE)" >> $(HEADER_FILE)
	@echo "" >> $(HEADER_FILE)
	@echo "#endif" >> $(HEADER_FILE) 
