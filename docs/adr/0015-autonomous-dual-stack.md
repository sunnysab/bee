# ADR-0015：自动验证第二地址族，不复制业务会话

状态：私有Lab本地真实UDP验证；非IPv6 NAT/物理机验收。

## 问题与决定

Directory按Peer排除READY可以防止浪费拨号信用，却会让首个IPv4 Neighbor成功后永久不验证IPv6。M5按已验证的(Peer,地址族)排除候选，未验证的另一UDP族仍受相同每Hint/Peer/全局预算并独立走Cookie、Subject签名、Noise与双向READY。TLS可用性仍不能从UDP Hint推断。

新的族只加入有界configured/endpoints候选集，不写validated、Hop key或Label；每Peer最多保留两族的configured目标。入向带票SIGNAL1已通过原准入/replay后，若是未配置的新族且另一族仍活，可追加而不退休另一族；同族NAT端口/地址替换仍走ADR0011的退休/重入网，不借Hint绕过PathChallenge。

新Neighbor Noise可以产生新Hop Epoch，旧Hop绑定Path由原Controller退休重建；E2E Session/Counter不因underlay族变更而复制或重置。两族都可由同一当前Hop Epoch、业务Epoch与Path取得真实READY transport，数据加密仍借同一Session。

同时发起已READY邻接rekey时，已有活tuple算可达证明，即便cookie_retries为0也按NodeID确定性消解，不能两边都误认为“无证明出向”而取消双方事务。只有无活tuple且尚未拿到匹配Cookie的出向初始状态才让位于经认证入向；任何已split状态不动。

## 验证与边界

本地双Node仅自身身份/Ticket+Bootstrap双族地址与应用目标，自动取得双方Udp4/Udp6 Link及业务Path。真实分别从IPv4、IPv6 socket交付，Header Counter为0/1，接收socket不同、E2E/Hop Epoch相同，源业务Session只有一个。另验证已READY双边同时rekey不丢掉双方。

双族只改善可用承载，不宣称单流聚合或性能；IPv4 NAT/Relay十轮与本地IPv6真实socket分别记证据，不能外推成IPv6 NAT或三物理机通过。默认M4行为不变。
