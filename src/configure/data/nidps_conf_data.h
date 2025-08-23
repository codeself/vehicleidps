#ifndef _NIDPS_CONF_DATA_H_
#define _NIDPS_CONF_DATA_H_

const char *nidps_cfg_yaml = "\
%YAML 1.1\n\
---\n\
\n\
vars:\n\
  address-groups:\n\
    HOME_NET: \"[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]\"\n\
    EXTERNAL_NET: \"!$HOME_NET\"\n\
  port-groups:\n\
    HTTP_PORTS: \"80\"\n\
    SHELLCODE_PORTS: \"!80\"\n\
    ORACLE_PORTS: 1521\n\
    SSH_PORTS: 22\n\
    DNP3_PORTS: 20000\n\
    MODBUS_PORTS: 502\n\
    FILE_DATA_PORTS: \"[$HTTP_PORTS,110,143]\"\n\
    FTP_PORTS: 21\n\
    GENEVE_PORTS: 6081\n\
    VXLAN_PORTS: 4789\n\
    TEREDO_PORTS: 3544\n\
\n\
capture-dev: ens33\n\
default-log-dir: /data/vsendpoint/log/\n\
outputs:\n\
  - fast:\n\
      enabled: no\n\
      filename: fast.log\n\
      append: yes\n\
  - eve-log:\n\
      enabled: no\n\
      filetype: regular\n\
      filename: eve.json\n\
      level: Info\n\
\n\
af-packet:\n\
  - interface: default\n\
    threads: auto\n\
\n\
app-layer:\n\
  protocols:\n\
    modbus:\n\
      enabled: no\n\
    enip:\n\
      enabled: no\n\
    dnp3:\n\
      enabled: no\n\
    krb5:\n\
      enabled: no\n\
    rfb:\n\
      enabled: no\n\
    rdp:\n\
      enabled: no\n\
    mqtt:\n\
      enabled: yes\n\
    snmp:\n\
      enabled: yes\n\
    ikev2:\n\
      enabled: yes\n\
    tls:\n\
      enabled: yes\n\
      detection-ports:\n\
        dp: 443\n\
      ja3-fingerprints: true\n\
    dcerpc:\n\
      enabled: yes\n\
    ftp:\n\
      enabled: yes\n\
    ssh:\n\
      enabled: yes\n\
    http2:\n\
      enabled: yes\n\
    smtp:\n\
      enabled: yes\n\
      raw-extraction: no\n\
      mime:\n\
        decode-mime: yes\n\
        decode-base64: yes\n\
        decode-quoted-printable: yes\n\
        header-value-depth: 20\n\
        extract-urls: yes\n\
        body-md5: no\n\
      inspected-tracker:\n\
        content-limit: 100\n\
        content-inspect-min-size: 1024\n\
        content-inspect-window: 1024\n\
    imap:\n\
      enabled: detection-only\n\
    smb:\n\
      enabled: yes\n\
      detection-ports:\n\
        dp: 139, 445\n\
    nfs:\n\
      enabled: yes\n\
    tftp:\n\
      enabled: yes\n\
    dns:\n\
      tcp:\n\
        enabled: yes\n\
        detection-ports:\n\
          dp: 53\n\
      udp:\n\
        enabled: yes\n\
        detection-ports:\n\
          dp: 53\n\
    http:\n\
      enabled: yes\n\
      libhtp:\n\
         default-config:\n\
           personality: IDS\n\
           request-body-limit: 100kb\n\
           response-body-limit: 100kb\n\
           request-body-minimal-inspect-size: 32kb\n\
           request-body-inspect-window: 4kb\n\
           response-body-minimal-inspect-size: 40kb\n\
           response-body-inspect-window: 16kb\n\
           response-body-decompress-layer-limit: 2\n\
           http-body-inline: auto\n\
           swf-decompression:\n\
             enabled: yes\n\
             type: both\n\
             compress-depth: 100kb\n\
             decompress-depth: 100kb\n\
           double-decode-path: no\n\
           double-decode-query: no\n\
    ntp:\n\
      enabled: yes\n\
    dhcp:\n\
      enabled: yes\n\
    sip:\n\
      enabled: yes\n\
    someip:\n\
      enabled: yes\n\
    doip:\n\
      enabled: yes\n\
    gb32960:\n\
      enabled: yes\n\
asn1-max-frames: 256\n\
#run-as:\n\
#  user: suri\n\
#  group: suri\n\
coredump:\n\
  max-dump: 0\n\
max-pending-packets: 1024\n\
#default-packet-size: 1514\n\
unix-command:\n\
  enabled: no\n\
legacy:\n\
  uricontent: enabled\n\
packet-alert-max: 5\n\
engine-analysis:\n\
  rules-fast-pattern: yes\n\
  rules: yes\n\
pcre:\n\
  match-limit: 3500\n\
  match-limit-recursion: 1500\n\
host-os-policy:\n\
  windows: [0.0.0.0/0]\n\
  bsd: []\n\
  bsd-right: []\n\
  old-linux: []\n\
  linux: []\n\
  old-solaris: []\n\
  solaris: []\n\
  hpux10: []\n\
  hpux11: []\n\
  irix: []\n\
  macos: []\n\
  vista: []\n\
  windows2k3: []\n\
defrag:\n\
  memcap: 2mb\n\
  #memcap-policy: ignore\n\
  hash-size: 1024\n\
  trackers: 1024\n\
  max-frags: 1024\n\
  prealloc: yes\n\
  timeout: 60\n\
flow:\n\
  memcap: 4mb\n\
  hash-size: 1024\n\
  prealloc: 256\n\
  emergency-recovery: 30\n\
vlan:\n\
  use-for-tracking: true\n\
flow-timeouts:\n\
  default:\n\
    new: 30\n\
    established: 300\n\
    closed: 0\n\
    bypassed: 100\n\
    emergency-new: 10\n\
    emergency-established: 100\n\
    emergency-closed: 0\n\
    emergency-bypassed: 50\n\
  tcp:\n\
    new: 60\n\
    established: 600\n\
    closed: 60\n\
    bypassed: 100\n\
    emergency-new: 5\n\
    emergency-established: 100\n\
    emergency-closed: 10\n\
    emergency-bypassed: 50\n\
  udp:\n\
    new: 30\n\
    established: 300\n\
    bypassed: 100\n\
    emergency-new: 10\n\
    emergency-established: 100\n\
    emergency-bypassed: 50\n\
  icmp:\n\
    new: 30\n\
    established: 300\n\
    bypassed: 100\n\
    emergency-new: 10\n\
    emergency-established: 100\n\
    emergency-bypassed: 50\n\
stream:\n\
  memcap: 4mb\n\
  checksum-validation: yes\n\
  inline: auto\n\
  reassembly:\n\
    memcap: 4mb\n\
    depth: 256kb\n\
    toserver-chunk-size: 256\n\
    toclient-chunk-size: 256\n\
    randomize-chunk-size: yes\n\
host:\n\
  hash-size: 128\n\
  prealloc: 64\n\
  memcap: 128kb\n\
detect:\n\
  profile: medium\n\
  custom-values:\n\
    toclient-groups: 3\n\
    toserver-groups: 25\n\
  sgh-mpm-context: auto\n\
  inspection-recursion-limit: 3000\n\
  prefilter:\n\
    default: mpm\n\
  profiling:\n\
    grouping:\n\
      dump-to-disk: false\n\
      include-rules: false\n\
      include-mpm-stats: false\n\
mpm-algo: auto\n\
spm-algo: auto\n\
threading:\n\
  set-cpu-affinity: no\n\
  cpu-affinity:\n\
    - management-cpu-set:\n\
        cpu: [ 0 ]\n\
    - receive-cpu-set:\n\
        cpu: [ 0 ]\n\
    - worker-cpu-set:\n\
        cpu: [ \"all\" ]\n\
        mode: \"exclusive\"\n\
        # threads: 3\n\
        prio:\n\
          low: [ 0 ]\n\
          medium: [ \"1-2\" ]\n\
          high: [ 3 ]\n\
          default: \"medium\"\n\
  detect-thread-ratio: 1.0\n\
luajit:\n\
  states: 128\n\
nfq:\n\
#  mode: accept\n\
#  repeat-mark: 1\n\
#  repeat-mask: 1\n\
#  bypass-mark: 1\n\
#  bypass-mask: 1\n\
#  route-queue: 2\n\
#  batchcount: 20\n\
#  fail-open: yes\n\
pfring:\n\
  - interface: eth0\n\
    threads: auto\n\
    cluster-id: 99\n\
    cluster-type: cluster_flow\n\
default-rule-path: /data/fake/cfg/\n\
#rule-files:\n\
#  - fake.rules\n\
classification-file: /data/vsendpoint/cfg/classification.config\n\
reference-config-file: /data/vsendpoint/cfg/reference.config\n\
threshold-file: /data/vsendpoint/cfg/threshold.config\n\
";

const char *nidps_classification_conf = "\
# config classification:shortname,short description,priority\n\
config classification: not-suspicious,Not Suspicious Traffic,3\n\
config classification: unknown,Unknown Traffic,3\n\
config classification: bad-unknown,Potentially Bad Traffic, 2\n\
config classification: attempted-recon,Attempted Information Leak,2\n\
config classification: successful-recon-limited,Information Leak,2\n\
config classification: successful-recon-largescale,Large Scale Information Leak,2\n\
config classification: attempted-dos,Attempted Denial of Service,2\n\
config classification: successful-dos,Denial of Service,2\n\
config classification: attempted-user,Attempted User Privilege Gain,1\n\
config classification: unsuccessful-user,Unsuccessful User Privilege Gain,1\n\
config classification: successful-user,Successful User Privilege Gain,1\n\
config classification: attempted-admin,Attempted Administrator Privilege Gain,1\n\
config classification: successful-admin,Successful Administrator Privilege Gain,1\n\
# NEW CLASSIFICATIONS\n\
config classification: rpc-portmap-decode,Decode of an RPC Query,2\n\
config classification: shellcode-detect,Executable code was detected,1\n\
config classification: string-detect,A suspicious string was detected,3\n\
config classification: suspicious-filename-detect,A suspicious filename was detected,2\n\
config classification: suspicious-login,An attempted login using a suspicious username was detected,2\n\
config classification: system-call-detect,A system call was detected,2\n\
config classification: tcp-connection,A TCP connection was detected,4\n\
config classification: trojan-activity,A Network Trojan was detected, 1\n\
config classification: unusual-client-port-connection,A client was using an unusual port,2\n\
config classification: network-scan,Detection of a Network Scan,3\n\
config classification: denial-of-service,Detection of a Denial of Service Attack,2\n\
config classification: non-standard-protocol,Detection of a non-standard protocol or event,2\n\
config classification: protocol-command-decode,Generic Protocol Command Decode,3\n\
config classification: web-application-activity,access to a potentially vulnerable web application,2\n\
config classification: web-application-attack,Web Application Attack,1\n\
config classification: misc-activity,Misc activity,3\n\
config classification: misc-attack,Misc Attack,2\n\
config classification: icmp-event,Generic ICMP event,3\n\
config classification: inappropriate-content,Inappropriate Content was Detected,1\n\
config classification: policy-violation,Potential Corporate Privacy Violation,1\n\
config classification: default-login-attempt,Attempt to login by a default username and password,2\n\
# Update\n\
config classification: targeted-activity,Targeted Malicious Activity was Detected,1\n\
config classification: exploit-kit,Exploit Kit Activity Detected,1\n\
config classification: external-ip-check,Device Retrieving External IP Address Detected,2\n\
config classification: domain-c2,Domain Observed Used for C2 Detected,1\n\
config classification: pup-activity,Possibly Unwanted Program Detected,2\n\
config classification: credential-theft,Successful Credential Theft Detected,1\n\
config classification: social-engineering,Possible Social Engineering Attempted,2\n\
config classification: coin-mining,Crypto Currency Mining Activity Detected,2\n\
config classification: command-and-control,Malware Command and Control Activity Detected,1\n\
# self define \n\
config classification: malform-packet,Malformed Packet,3\n\
config classification: exploit,Malformed Packet,2\n\
config classification: worm,Worm,2\n\
config classification: shellcode,Shellcode,2\n\
config classification: netscan,Net Scan(amap nmap...),3\n\
config classification: malware,Common Exploit,2";

const char *nidps_reference_conf = "\
config reference: cve       http://cvedetails.com/cve/\n\
config reference: secunia   http://www.secunia.com/advisories/\n\
config reference: arachNIDS http://www.whitehats.com/info/IDS\n\
";

const char *nidps_threshold_conf = "\
# The syntax is the following:\n\
# threshold gen_id <gen_id>, sig_id <sig_id>, type <limit|threshold|both>, track <by_src|by_dst>, count <n>, seconds <t>\n\
# event_filter gen_id <gen_id>, sig_id <sig_id>, type <limit|threshold|both>, track <by_src|by_dst>, count <n>, seconds <t>\n\
threshold gen_id 1, sig_id 0, type threshold, track by_src, count 1, seconds 10\n\
";

#endif
