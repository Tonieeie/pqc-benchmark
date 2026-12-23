# 学习笔记：这个项目里每个结果背后的原因

这份笔记解释这个 benchmark 的设计选择，以及每张图为什么长这样。英文版的结论见 [README](README.md)，交互页面见
https://tonieeie.github.io/pqc-benchmark/ 。

---

## 1. 这个项目在回答什么问题

后量子迁移最实际的问题是：**把 RSA / 椭圆曲线换成 ML-KEM / ML-DSA，要付出什么代价？** 代价有两种：

- **字节**：公钥、密文、签名变大多少，网络协议和设备装不装得下。
- **时间**：生成密钥、加解密、签名验签变慢多少。

结论一句话：**代价主要在字节，不在速度。**

---

## 2. 核心概念速览

### Shor 和 Grover：为什么只换公钥算法

- **Shor 算法**能在大规模容错量子计算机上高效解决*大整数分解*和*离散对数*。RSA 靠前者，椭圆曲线（ECDH、ECDSA、X25519、Ed25519）靠后者，所以全部被破解。加长密钥没用，因为攻击代价只随密钥长度多项式增长。
- **Grover 算法**对对称密码只有平方级加速，相当于把密钥长度减半。AES-256、SHA-384 依然安全。所以迁移只涉及公钥算法。

### KEM 是什么，为什么把 RSA 和 X25519 也"包装"成 KEM 来测

KEM（密钥封装机制）有三步：

1. 接收方 **keygen**：生成公钥 / 私钥。
2. 发送方 **encaps**：用公钥生成一个随机共享密钥 + 一段密文。
3. 接收方 **decaps**：用私钥从密文里恢复同一个共享密钥。

ML-KEM 天生就是 KEM。为了公平比较，我把经典算法也套进同一接口（HPKE / RFC 9180 就是这么做的）：

- X25519 / ECDH：encaps = 生成一对临时密钥并做 DH，"密文"就是临时公钥。
- RSA：encaps = 用 RSA-OAEP 加密一个随机的 32 字节秘密。

这样三列（keygen / encaps / decaps）对每个算法的含义都一样，速度才能放在一起比。

### NIST 安全等级

等级比较的是**攻击要花多少计算资源**，不是说两种算法依赖同一个困难问题。ML-KEM 靠格问题（Module-LWE），AES 只能被穷举密钥，两者原理完全不同。NIST 拿 AES 密钥穷举和 SHA 碰撞搜索当"尺子"，是因为这两种攻击的代价在经典和量子情况下都算得最清楚。比如"等级 1"的意思是：任何攻击破解该算法的代价，都不低于穷举 AES-128 密钥。

| 等级 | 破解代价不低于 | 达到该等级的算法 |
|---|---|---|
| 1 | 穷举 AES-128 密钥 | ML-KEM-512、Falcon-512、SLH-DSA-128 |
| 2 | 找 SHA-256 碰撞 | ML-DSA-44 |
| 3 | 穷举 AES-192 密钥 | ML-KEM-768、ML-DSA-65 |
| 5 | 穷举 AES-256 密钥 | ML-KEM-1024、ML-DSA-87 |

这样定级的好处是能和对称密码对齐：TLS 先用 KEM 协商密钥，再用 AES 加密数据，整条链的强度取决于最弱的一环。注意"不低于"不是精确相等，格攻击的代价估算本身有不确定性。ML-KEM-512 是否够等级 1 曾有争论，NIST 认为够但余量不大，所以实际部署通常默认用 ML-KEM-768。

经典算法的量子安全等级是"无"：RSA-2048 约 112 位经典安全，P-256 / X25519 约 128 位，但对量子计算机都是 0。

### 混合（hybrid）是什么

X25519 + ML-KEM-768 同时跑两个算法，把两个共享密钥拼起来再进 TLS 的密钥派生。**只要其中一个没被破，连接就安全。**
原因是格密码比 RSA 年轻得多，大家想要一份保险。代价是两者字节相加：客户端发 1,184 + 32 = 1,216 字节，服务器回 1,088 + 32 = 1,120 字节。

---

## 3. 每张图为什么长这样

### 3.1 尺寸

**X25519 只有 32 字节**：公钥就是椭圆曲线上的一个点（只存 x 坐标）。256 位曲线上，已知最好的经典攻击（Pollard rho）大约要 2^128 步，所以 32 字节就够了。

**RSA-2048 公钥 270 字节**：模数 n 本身 256 字节，加上指数 e = 65537 和 DER 编码头。

**ML-KEM 为什么大：** 安全性基于 Module-LWE 问题。公钥大致是 *t = A·s + e*：

- 所有东西都是 256 个系数的多项式，系数模 q = 3329，每个系数要 12 bit。
- 公钥 = t（k 个多项式）+ 32 字节种子 ρ。ML-KEM-768 中 k = 3：

  **3 × 256 × 12 / 8 + 32 = 1,152 + 32 = 1,184 字节**

- 矩阵 A 不放进公钥：双方用种子 ρ 通过 SHAKE128 各自展开出同一个 A。否则光 A 就要 9 × 384 = 3,456 字节。
- 密文做了压缩：u 每个系数只留 10 bit，v 只留 4 bit：

  **3 × 256 × 10 / 8 + 256 × 4 / 8 = 960 + 128 = 1,088 字节**

- 私钥 2,400 字节里包含一份公钥：decaps 要"重新加密一遍"来检查密文是否被篡改（Fujisaki–Okamoto 变换），这一步需要公钥。所以私钥 = ŝ (1,152) + 公钥 (1,184) + H(pk) (32) + z (32) = 2,400。

为什么要这么多系数？没有噪声 e 的话，从 t 和 A 求 s 就是解线性方程组；加了噪声之后，经典和量子都没有已知的高效算法。但要达到足够难度，维度（k × 256 = 768）必须很高，每个系数都得发出去。

**ML-DSA 签名为什么更大（3,309 字节）：** 签名主要是响应向量 z：l 个多项式，每个系数 20 bit（γ₁ = 2^19）。ML-DSA-65 中 l = 5：

  **c̃ (48) + z (5 × 256 × 20 / 8 = 3,200) + 提示位 h (ω + k = 55 + 6 = 61) = 3,309 字节**

公钥 = ρ (32) + t₁（k = 6 个多项式，每个系数只公开高 10 bit）= 32 + 6 × 320 = 1,952 字节。

页面"Anatomy"部分就是把这些公式画出来，并和 liboqs 实测的字节数对比，全部吻合。

**其他后量子算法：**

- **SLH-DSA**（FIPS 205，基于哈希）：公钥只有 32 字节，签名却有 7,856（128s）或 17,088（128f）字节。签名是一大串哈希树路径（Merkle 树 + FORS）。好处是安全性只依赖哈希函数，假设最保守。
- **Falcon-512**（将成为 FN-DSA）：签名约 655 字节，是格签名里最小的，但实现复杂（需要浮点运算和精细采样），所以标准化比 ML-DSA 晚。签名长度不固定，页面上显示的是平均值。
- **Classic McEliece**：公钥 261,120 字节（一个巨大的纠错码矩阵），密文却只有 96 字节。它展示了另一种极端。NIST 选格密码作为默认，就是因为格在大小和速度之间最均衡。
- **HQC**：NIST 2025 年选中的备用 KEM（基于编码）。当前 liboqs 构建默认没有启用，所以结果里没有它。

### 3.2 速度

**RSA 密钥生成为什么又慢又不稳定：** 要随机挑选大数，再做素性测试，直到找到两个 1024 位素数。需要试多少次是随机的，所以耗时波动很大（看表格里的四分位区间）。

**RSA 为什么验签快、签名慢：** 验签用公钥指数 e = 65537（很小），签名用私钥指数 d（和 n 一样大）。

**ML-KEM 为什么快：** 多项式乘法用 NTT（数论变换，类似 FFT）做，复杂度 O(n log n)；系数只有 12 bit，很适合 AVX2 这类 SIMD 指令并行处理。
实测（GitHub Actions 的 Linux 机器，AMD EPYC 7763）：ML-KEM-768 一次完整交换（keygen + encaps + decaps）约 61 µs，X25519 约 150 µs，**ML-KEM 反而快 2.5 倍**。RSA-2048 光生成一次密钥就要约 40 ms。

**还能更快吗：** 能，但意义不大。Anthropic 的 crypto-notes 里有一份工作笔记（[000003](https://github.com/anthropics/crypto-notes/tree/a9d52cd52f439085d5bcb306a8c318cd258878e9/notes/000003-fast-mlkem-mldsa)），写了一个针对具体 CPU 调过的库 fastpq。[`implementations/`](implementations/compare.c) 用 C 直接调用两个库，喂完全相同的随机字节，先要求密钥、密文、共享密钥、签名逐字节相同（每个参数集 1,000 次），再计时。AMD EPYC 7763 上，ML-KEM-768 一次完整交换 liboqs 要 47 µs，fastpq 要 19 µs，**快约 2.4 倍**。但字节数是标准定死的，再快的代码也省不掉多出来的那个往返。

这次对比还顺便量出了 Python 的开销：同样的 liboqs 调用，从 Python 走比从 C 走每次多 3–7 µs（Python 本身、封装层和系统随机数），比原来估计的"约 1 µs"大。

**ML-DSA 和 Ed25519 比：** 签名慢约 3.4 倍（121 µs vs 36 µs），验签反而快约 2 倍（57 µs vs 115 µs）。

**ML-DSA 签名为什么比验签慢、而且波动大：** 签名用了**拒绝采样**（rejection sampling）：生成候选签名后检查它会不会泄露私钥信息，不合格就重来。按 FIPS 204，平均要试约 4–5 次，所以签名时间是随机的。验签只算一次。

**SLH-DSA 签名为什么极慢：** 要计算成千上万次哈希来构建哈希树。"s"（small）版本签名更小但更慢，"f"（fast）版本相反。

**Falcon 密钥生成为什么慢：** 要解一个 NTRU 方程，计算量大。

**为什么报告中位数和四分位区间，而不是平均值：** 计时会被操作系统调度、CPU 频率变化、Python 垃圾回收打断，产生偶发的极大值。中位数不受这些异常值影响；四分位区间（中间 50% 的运行时间范围）反映波动。

**为什么用对数坐标：** RSA-3072 密钥生成约 100 毫秒，ML-KEM 操作是几十微秒，相差几千倍。线性坐标下小的柱子全挤成一条线；对数坐标下每条网格线是上一条的 10 倍，所有算法都看得清。

### 3.3 TLS 握手

一次 TLS 1.3 握手里的公钥字节：

1. 客户端 key share（KEM 公钥）
2. 服务器 key share（KEM 密文）
3. 证书链：通常是叶证书 + 中间证书，即 **2 个公钥 + 2 个签名**
4. CertificateVerify：服务器用私钥签一次，证明持有私钥
5. 证书透明度（CT）：通常还带 2 个签名

所以**签名算法的大小要付 4–5 次**，而 KEM 只付一次。这就是"密钥交换容易迁移、签名难迁移"的原因。

两个参考线：

- **1 个包 ≈ 1,460 字节**（以太网 MTU 1500 减去 IP/TCP 头）。混合 key share 1,216 字节加上 ClientHello 其他字段，就超过一个包。标准允许这样，但浏览器推出混合密钥交换时，确实发现一些服务器和中间设备默认 ClientHello 只有一个包而出错。
- **10 个包 ≈ 14,600 字节**：TCP 初始拥塞窗口（RFC 6928）。服务器第一轮最多发这么多，超过就要等客户端的 ACK，**多一个往返（RTT）**。ML-DSA-65 全套下来服务器要发约 21.6 KB 公钥数据，光这部分就超了。

### 3.4 真实握手：方案 B 的测量结果

上面的计算器只是把密钥和签名的字节数加起来。为了验证它，我在 GitHub Actions 的 Linux 机器上跑了**真实的 TLS 1.3 握手**：OpenSSL 3.5 的 `s_server` 和 `s_client`，服务器出示"叶证书 + 中间 CA 证书"，客户端用根证书验证；用 tcpdump 抓下每一个字节。OpenSSL 3.5 是第一个原生支持 ML-KEM、ML-DSA 和混合组 `X25519MLKEM768` 的版本，不需要 oqs-provider。代码、每一步和踩过的坑见 [tls-demo/README.md](tls-demo/README.md)，页面第 6 节有交互图。

| 密钥交换 + 证书 | 整个握手 | 计算器估算 | 服务器第一轮 | 50 ms RTT 下耗时 |
|---|---:|---:|---:|---:|
| X25519 + ECDSA P-256 | 2,003 B | 386 B（19%） | 2 个包 | 51 ms |
| X25519 + RSA-2048 | 2,978 B | 1,372 B（46%） | 2 个包 | 52 ms |
| X25519MLKEM768 + ECDSA P-256 | 4,266 B | 2,658 B（62%） | 2 个包 | 52 ms |
| X25519MLKEM768 + ML-DSA-44 | 13,805 B | 12,220 B（89%） | 9 个包 | 52 ms |
| X25519MLKEM768 + ML-DSA-65 | 17,753 B | 16,167 B（91%） | 13 个包 | 101 ms |
| X25519MLKEM768 + ML-DSA-87 | 22,987 B | 21,401 B（93%） | 17 个包 | 103 ms |
| ML-KEM-1024 + ML-DSA-87 | 23,787 B | 22,201 B（93%） | 18 个包 | 102 ms |

**结论 1：计算器算的部分一个字节都不差，差的是它没算的部分。** 线上的 key share、公钥、签名和计算器完全一致。多出来的是：

- **证书里的其他字段**（两张证书共约 1,040 字节）：签发者和主体的名字、有效期、序列号、三个算法标识（AlgorithmIdentifier），以及扩展：证书覆盖的域名（SAN）、密钥用途、签发者证书和吊销列表的 URL、策略、密钥标识符。每张证书约 500 字节，和算法无关。
- **DER 编码**：证书是 ASN.1 结构，每个字段前面都有标签和长度。ECDSA 签名在证书里不是 64 字节的 r‖s，而是两个 DER 整数，70–72 字节。
- **TLS 自身的开销**（约 560 字节）：ClientHello 里的随机数、会话 ID、密码套件、SNI、签名算法列表等扩展；双方各一条 Finished（SHA-384 下各 48 字节）；每条记录 5 字节头，每条加密记录 16 字节认证标签，还有兼容旧中间设备的 ChangeCipherSpec。

这部分开销在所有组合里都是 **约 1.6 KB**，几乎不变。所以经典算法的握手里，密码学数据只占五分之一；换成 ML-DSA 后占九成。

**结论 2：多一个往返是真的。** Linux 默认初始拥塞窗口是 10 个包（每包 1,448 字节载荷，因为 TCP 时间戳占 12 字节）。用 `tc netem` 让每个包延迟 25 ms（往返 50 ms）后：

- ML-DSA-44 的服务器第一轮是 9 个包，一次发完，握手 52 ms，一个往返。
- ML-DSA-65 要 13 个包。抓包能清楚看到：服务器发完第 10 个包就停下，等客户端的 ACK 回来（50 ms 后）才发剩下 3 个，握手变成 101 ms，**两个往返**。ML-DSA-87 同理。
- 真实证书还带 2–3 个证书透明度（CT）签名。如果 CT 日志将来也用 ML-DSA 签名，ML-DSA-44 也会超出窗口。

**结论 3：ClientHello 的细节。** 只提供 X25519MLKEM768 时，OpenSSL 的 ClientHello 是 1,417 字节，刚好还能放进一个包。但 OpenSSL 3.5 默认会同时发 X25519MLKEM768 和 X25519 两个 key share（服务器只认 X25519 时就不用多一个往返），于是变成 1,475 字节、两个包。浏览器的 ClientHello 扩展更多，也放不进一个包。

**结论 4：CPU 不是问题。** 在没有网络延迟的回环接口上，一次完整的 ML-DSA-65 握手约 2.0 ms，X25519 + ECDSA 约 1.0 ms。后量子 TLS 的代价是往返次数，不是计算时间。

**结论 5：ASD 的 2030 年目标组合。** ISM 要求新产品最迟 2030 年支持 ML-KEM-1024 和 ML-DSA-87，而且不推荐混合方案。这个组合的整个握手是 23,787 B，约为经典握手的 12 倍，也是两个往返。它只比 X25519MLKEM768 + ML-DSA-87 多 800 字节，但 ClientHello 变成 1,769 字节，自己就要占两个包。

**这些数字是怎么核对的：** TLS 1.3 在 ServerHello 之后全部加密，抓包看不到证书。`s_client -msg` 会打印解密后的每条握手消息，脚本解析它，并且要求：抓包里的 ClientHello / ServerHello 和 `-msg` 打印的逐字节相同；加密记录长度 = 明文消息 + 17 字节（内容类型 1 + 认证标签 16）；key share、公钥、签名的长度符合 FIPS 203 / 204；各部分加起来正好等于总数。有任何一项不对，脚本直接报错。

---

### 3.5 澳洲的实际应用：谁已经用上了 ML-KEM

**先说结论：** 公开宣布"我们部署了 ML-KEM"的澳洲机构很少，但很多澳洲网站其实已经在用了，大多是它们的 CDN（内容分发网络）替它们打开的。

**我自己测的（2026-12-06）：** 用 Node.js 24（自带 OpenSSL 3.5）给 60 个澳洲知名网站各发一次 TLS 1.3 握手，**只**提供 `X25519MLKEM768` 这一个密钥交换组。

- 握手成功，说明服务器支持混合 ML-KEM；失败，说明它只支持经典算法。
- 为什么只提供这一个：如果同时提供 X25519，服务器可以悄悄选经典的那个，就测不出来了。
- 再用一次普通连接跟随跳转、读响应头和 DNS 的 CNAME 记录，判断网站托管在哪家 CDN（比如 CNAME 指向 `*.cloudfront.net` 就是亚马逊 CloudFront，指向 `*.edgekey.net` 就是 Akamai）。

**结果：**

- **53/60 个网站支持混合 ML-KEM**。银行 12/12 全部支持，包括四大行的网银登录页；政府 11/12。
- **决定因素是托管商，不是机构本身**：Cloudflare 15/15、CloudFront 13/13、Imperva 5/5、Akamai 18/20；自己托管服务器的 3 个网站（TPG、ANU、UQ）都不支持。
- 有 5 个网站连 TLS 1.3 都还没开（TPG、ANU、Virgin Australia、SBS、悉尼先驱晨报）。混合密钥交换只能放在 TLS 1.3 里，所以它们根本用不了。
- 这和 UNSW 的大规模研究结论一致：采用率主要由托管基础设施决定。

**这个测量说明不了什么（面试时主动说出来，显得严谨）：**

- 只看得到"前门"，也就是浏览器到 CDN 边缘服务器这一段。CDN 到源服务器、内部系统、VPN、支付网络、数据库都看不到，而 ASD 2030 年的期限真正难的是这些。
- 证书（身份认证）全都还是 RSA 或 ECDSA。这一部分只要在连接的那一刻安全就行，不怕"先存后解"，所以可以晚一点迁移。
- 只是一个地点、一天的结果，CDN 配置随时会变。

**新闻（每条都核对过原文）：**

- **2026 年 12 月，UNSW 悉尼**推出澳洲 PQC 观测站，每月扫描 25 万多个澳洲域名，持续到 2030 年。研究发现，到 2026 年 3 月，约 57% 的政府域名（英国政府域名是 47%）、53% 的全国样本域名已在协商混合后量子密钥交换。[UNSW 新闻](https://www.unsw.edu.au/newsroom/news/2026/12/australia-has-a-plan-for-quantum-safe-security-but-how-do-we-know-if-its-working) · [论文](https://arxiv.org/abs/2607.29005)
- **2026 年 12 月，Senetas**（ASX 上市的澳洲加密设备公司）表示，它的网络加密机支持美国 2024 年发布的后量子标准，并能通过软件在现场升级，不用换硬件。[SecurityBrief Australia](https://securitybrief.com.au/story/senetas-says-encryptors-ready-for-post-quantum-standards)
- **2026 年 12 月，ASD** 要求厂商把产品做成算法可替换（crypto-agile），并支持 ML-KEM-1024、ML-DSA-87 等 ASD 批准的算法。时间点：2026 年底前定好迁移计划，2028 年底前开始迁移关键系统，2030 年后不再使用传统公钥密码。[ASD 博客](https://www.cyber.gov.au/blog/acting-now-on-post-quantum-cryptography) · [规划指引](https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography)
- **到 2030/31 年，AusPayNet**（澳洲支付网络）把刷卡支付系统从 3DES 换成 AES，涉及 107.3 万台刷卡机和 2.11 万台 ATM。这是对称加密那一半；公钥部分是另一个步骤。[AusPayNet](https://auspaynet.com.au/insights/AES_Migration)

**我没放进去的：** 有网站报道"联邦银行和西太平洋银行启动 ML-KEM 银行间报文试点"，但我只找到一个聚合网站的说法，找不到银行自己的公告或其他来源，所以没有采用。媒体说"AusPayNet 把终端迁移到后量子标准"也不准确：官方说的是迁到 AES，后量子公钥部分还没开始实施。

### 3.6 什么时候迁移、值不值得：利弊和量子计算进展（2026 年 12 月核实）

对应网页第 8 节。这一节的数字变化很快，**面试前请再查一次**。所有数字都附了来源；查不到可靠来源的，我没有写进来。

#### 迁移带来什么、代价是什么

| 好处 | 代价 / 风险 |
|---|---|
| 防住"先存后解"：长期保密的数据从下一次连接起就受保护 | 密钥和签名大约大 30–50 倍：智能卡、物联网设备、字段长度固定的老协议可能装不下（第 1–3 节） |
| 满足 ASD 2030 年期限、APRA 的要求、采购和厂商问卷 | ML-DSA-65 证书让实测握手多 13.5 KB，还多一个往返（第 6 节） |
| 几乎不花 CPU：ML-KEM-768 一次完整交换比 X25519 还快 2.5 倍（第 4 节） | ClientHello 变大，已经让一些服务器和中间设备出过错 |
| 混合方案保证安全性不低于现在，即使 ML-KEM 被攻破（第 5 节） | HSM、智能卡、嵌入式设备可能要换；APRA 预计迁移要好几年 |
| 迁移要先做密码资产盘点，这本身就让以后换算法更容易 | 算法还年轻，已经出现过实现漏洞（比如计时泄露）；后量子证书、FN-DSA、HQC 等标准都还在变 |

#### Mosca 不等式：要不要现在就迁移

Michele Mosca（滑铁卢大学）2015 年提出的经验法则：

> 如果 **X（数据要保密的年数）+ Y（迁移要花的年数）> Z（距离量子计算机出现的年数）**，那今天加密的数据已经有风险。

例子：财务记录要保密 7 年（X = 7），迁移按 ASD 的窗口算 4 年（Y = 4），假设 10 年后出现量子计算机（Z = 10）。7 + 4 = 11 > 10，**已经超了 1 年**。这个框架的好处是**不需要知道量子计算机哪天出现**：X 和 Y 是机构自己能控制的，Z 不确定，就按专家调查的概率做风险评估。网页第 8 节有可以拖动的计算器。

专家怎么看 Z：Global Risk Institute 2026 年 3 月发布的调查（26 位专家）认为，10 年内出现的可能性是 28–49%，15 年内是 51–70%。

#### 破解所需的资源一路在降

| 时间 | 目标 | 需要的物理量子比特 | 运行时间 | 谁 |
|---|---|---|---|---|
| 2019 年 5 月 | RSA-2048 | 约 2,000 万 | 约 8 小时 | Gidney 和 Ekerå（Google） |
| 2025 年 5 月 | RSA-2048 | 不到 100 万 | 不到一周 | Gidney（Google） |
| 2026 年 2 月 | RSA-2048 | 不到 10 万 | 摘要未写明 | Iceberg Quantum（悉尼），Pinnacle 架构 |
| 2026 年 3 月 | 256 位椭圆曲线 | 不到 50 万 | 几分钟 | Google Quantum AI |
| 2026 年 10 月 | RSA-2048 | 约 7.2 万 | 约 3.7 天 | Iceberg Quantum，Pinnacle 1.2（据报道，电路和解码器还没公开） |

要点：

- **降下来的主要原因是算法，不是硬件。** 2019 到 2025 年降了 20 倍，靠的全是纸面上更好的电路和纠错方法，并没有造出新机器。
- **椭圆曲线可能比 RSA 更早被破。** 这对项目很关键：X25519 和 ECDSA 都是椭圆曲线。Google 那篇论文没有公开攻击电路，而是用零知识证明来证明电路确实存在。
- 所有估算都假设 0.1% 的错误率和 1 微秒的纠错周期，这对应超导、光量子这类"快时钟"硬件。
- **差距仍然很大**：目前最好的纠错实验只用了 98–448 个物理比特。最小的已发表估算（10 万）大约是它的 220 倍。

#### 为什么"量子比特数"不是好指标

1. **物理比特 ≠ 逻辑比特。** 物理比特会出错，要用几十到上千个物理比特组成一个可靠的"逻辑比特"（量子纠错）。破解 RSA 要看的是能稳定运行多少逻辑比特、多少次操作。
2. **错误率比数量重要。** 只有错误率低于某个"阈值"，加更多比特才会让错误变少（即"低于阈值"，Google Willow 的意义就在这里）；否则比特越多，错误越多。
3. **时钟速度。** 超导和光量子的纠错周期是微秒级，离子阱和中性原子慢得多（Google 的论文专门把它们分成"快时钟"和"慢时钟"）。同样的算法，慢时钟机器要跑更久。
4. **连接方式。** 表面码只需要相邻比特互相作用；Iceberg 用的 QLDPC 码更省比特，但要求比特之间能远距离连接。

所以面试时如果有人说"某公司已经有 1,000 个量子比特了"，可以追问：错误率多少？能组成多少逻辑比特？

#### 各技术路线和代表机构

| 路线 | 原理（一句话） | 代表机构 | 最新可核实的进展 | 和澳洲的关系 |
|---|---|---|---|---|
| **超导** | 在接近绝对零度的芯片上，用超导电路做比特 | Google、IBM | Google Willow（2024 年 12 月，105 比特）：第一次做到比特越多、错误越少；IBM 计划 2029 年交付 Starling（200 个逻辑比特、1 亿次操作） | Q-CTRL 的误差抑制软件可以用在 IBM 等超导机器上 |
| **离子阱** | 用电磁场悬浮带电原子，用激光操控 | Quantinuum、IonQ | Quantinuum Helios（2025 年 11 月）：98 个物理比特，双比特门保真度 99.921%，48 个纠错后的逻辑比特 | Iceberg 据报道和 IonQ、Oxford Ionics 合作 |
| **中性原子** | 用激光"光镊"排列不带电的原子 | QuEra、Harvard/MIT | Nature（2025 年 11 月）：最多 448 个原子，表面码做到低于阈值 2.1 倍 | — |
| **光量子** | 用光子做比特，可以用现有半导体工厂生产 | PsiQuantum | 澳洲联邦和昆州政府 2024 年 4 月宣布约 9.4 亿澳元投资，在布里斯班建大规模容错量子计算机。我没找到可核实的 2026 年硬件里程碑 | 文档第二梯队 |
| **硅自旋** | 在硅芯片里用单个电子或原子核的自旋做比特，能借用现有芯片工艺 | Diraq、SQC | Diraq（Nature 2025）：在 imec 300 毫米工业晶圆上，单、双比特门保真度都超过 99%；2026 年 2 月获国家重建基金 2,000 万澳元。SQC（Nature 2025 年 12 月）：11 比特磷原子处理器，双比特门 99.9%，是硅基纪录 | 两家都在悉尼，文档第二梯队 |
| **纠错架构**（不是硬件） | 设计更省比特的纠错方案，可以用在多种硬件上 | Iceberg Quantum | Pinnacle（2026 年 2 月）：把破解 RSA-2048 估到 10 万物理比特以下 | 悉尼，文档第一梯队 |

Quantum Brilliance（金刚石色心、室温运行）文档里已经有，我没找到可核实的最新进展，面试时直接问对方即可。

#### 面试时可以这样说

"Resource estimates for breaking RSA-2048 fell from 20 million physical qubits in 2019 to under 100,000 in 2026, mostly through better algorithms rather than better hardware, and elliptic curves look even cheaper to break. The best error-correction experiments today use a few hundred qubits, so the gap is still large, but by Mosca's inequality, any data that must stay secret for a decade is already at risk."

#### 来源

- [Gidney & Ekerå 2019](https://arxiv.org/abs/1905.09749) · [Gidney 2025](https://arxiv.org/abs/2505.15917) · [Iceberg Pinnacle 2026](https://arxiv.org/abs/2602.11457) · [Pinnacle 1.2 报道](https://postquantum.com/security-pqc/iceberg-pinnacle-crevasse-rsa/) · [Google 椭圆曲线 2026](https://arxiv.org/abs/2603.28846)
- [Global Risk Institute 2025 报告](https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/)
- [Google Willow](https://blog.google/technology/research/google-willow-quantum-chip/) · [IBM Starling](https://newsroom.ibm.com/2025-06-10-IBM-Sets-the-Course-to-Build-Worlds-First-Large-Scale,-Fault-Tolerant-Quantum-Computer-at-New-IBM-Quantum-Data-Center) · [Quantinuum Helios](https://www.quantinuum.com/press-releases/quantinuum-announces-commercial-launch-of-new-helios-quantum-computer-that-offers-unprecedented-accuracy-to-enable-generative-quantum-ai-genqai) · [Harvard/MIT/QuEra](https://cua.mit.edu/publications/a-fault-tolerant-neutral-atom-architecture-for-universal-quantum-computation)
- [PsiQuantum（维基百科）](https://en.wikipedia.org/wiki/PsiQuantum) · [Diraq（维基百科）](https://en.wikipedia.org/wiki/Diraq) · [SQC 11 比特处理器](https://arxiv.org/abs/2506.03567) · [Iceberg 的合作伙伴（The Quantum Insider）](https://thequantuminsider.com/2026/03/31/q-day-just-got-closer-three-papers-in-three-months-are-rewriting-the-quantum-threat-timeline/)

## 4. 工程上的选择

- **Python + liboqs-python + cryptography**：liboqs 是 Open Quantum Safe 的 C 库，业界做 PQC 原型的标准工具；`cryptography` 底层是 OpenSSL。两边都从 Python 调用，每次调用会多出几微秒（liboqs 这边实测过，见 3.2）。
- **自动校验 FIPS 尺寸**：脚本把测到的字节数和 FIPS 203/204/205 的参数表对比，不一致就直接报错。保证图里的数字是对的。
- **Dockerfile + GitHub Actions**：任何人都能在干净的 Linux 机器上复现结果，这对 benchmark 的可信度很重要。
- **网页不用框架**：纯 HTML / CSS / JavaScript，图表直接画 SVG，没有依赖，GitHub Pages 直接托管。
- **颜色**：橙色 = 经典（会被 Shor 破解），蓝色 = 后量子，青色 = 混合。用脚本验证过对色盲读者也能区分；所有数值另有文字标签和完整数据表，不只靠颜色。

---

## 5. 踩过的坑（以及学到的东西）

### 在 Windows 上跑 benchmark

1. **Docker 起不来**：Docker Desktop 启动时要删除上次残留的 Unix socket 文件，但 Windows 报"系统无法访问此文件"，删不掉，只能重启电脑或绕开 Docker。
2. **改用 Zig 当 C 编译器**：本机没有 Visual Studio 或 gcc。用 `pip install ziglang` 拿到 Zig，用 `zig cc` 编译 liboqs，编译到最后一步缺 `ar`（打包静态库的工具），再用 `zig ar` 补上，成功生成 `liboqs.dll`。
3. **Windows 版 liboqs 没有 AVX2 优化**：ML-KEM / ML-DSA 的优化实现在这个构建里没启用，用的是可移植 C 代码，比 Linux 上的优化版慢。
4. **反常结果：ML-KEM 密钥生成比解封装还慢。** 这不合理，因为解封装要做更多运算（还要重新加密一次）。排查：单独测 liboqs 的随机数函数，每次调用约 113 微秒，而密钥生成本身的运算约 40 微秒。解封装是确定性的，不需要随机数，所以不受影响。

**教训：** benchmark 测的是调用路径上的一切，不只是算法本身。结果出来后要对照算法原理检查是否合理，才能发现这种问题。这个 Windows 结果保留在 `results/windows-portable-c.json`，页面上加 `?run=windows-portable-c` 可以查看。

### 真实握手（方案 B）踩的坑

1. **系统自带的 OpenSSL 不支持后量子**：Ubuntu 24.04 是 OpenSSL 3.0，我的 Windows 上是 1.1.1，Docker 又起不来，所以全部放到 GitHub Actions 里，从源码编译 OpenSSL 3.5.10。用静态编译（`no-shared`），因为系统的 `libssl.so.3` 文件名相同，动态链接时可能悄悄加载到旧库。
2. **证书是加密的**：TLS 1.3 里证书在加密记录里，抓包只能看到一条 11,600 字节的"应用数据"。解决办法是 `s_client -msg` 打印解密后的消息，再和抓包交叉核对。
3. **默认 ClientHello 带两个 key share**：不加 `-groups` 时 OpenSSL 3.5 同时发 X25519MLKEM768 和 X25519，会把 X25519 算两次。测量时每次只指定一个组，默认情况单独测（1,475 字节，两个包）。
4. **会话票据**：`s_server` 握手后默认马上发两条 NewSessionTicket，它们不属于握手，用 `-num_tickets 0` 关掉。
5. **回环接口一个"包"装下整个回合**：lo 的 MTU 是 65,536，还开着分段卸载（TSO/GSO），16 KB 的服务器回合在抓包里只是一个包。把 MTU 改成 1500，并用 `ethtool -K lo tso off gso off gro off` 关掉卸载；脚本发现超过 MSS 的段就报错。
6. **tcpdump 丢了最后几个连接**：第一次运行只找到 182 个连接（应该是 201 个）。原因是不加 `--immediate-mode` 时，libpcap 大约每秒才把一块数据交给 tcpdump，停止时还在内核缓冲区里的那块被丢弃了。
7. **端口复用**：回环上 Linux 可能复用还在 TIME_WAIT 的客户端端口（`net.ipv4.tcp_tw_reuse = 2`），所以按 SYN 而不是只按端口来区分连接。
8. **偶发的 "Address already in use"**：服务器一开始监听 44330 以上的端口，正好落在 Linux 分配给客户端的临时端口范围（32768–60999）里。跑了 1,400 次握手后，其中一个端口还被处于 TIME_WAIT 的客户端连接占着，`s_server` 绑定失败。改用 4430 起的端口就好了。
9. **`s_server` 读到 stdin 结束就退出**：所以脚本给它一个永远不写入的管道。
10. **Nagle 算法会不会影响计时？** `s_client` 关了 Nagle，`s_server` 没关，理论上最后一个不满的包可能要等 ACK。我编译了一个打开 `TCP_NODELAY` 的 `s_server` 对比，7 种组合的中位数相差都在 0.1 ms 以内，所以用原版就行。

**教训：** 测网络和测算法一样，要先确认测量工具本身没有把数字弄歪：抓包会丢包、回环接口不像真实网络、默认配置会多发东西。每一项都要有交叉核对。

---

## 6. 局限性

- 这是性能比较，不是安全评估。没有测常数时间、侧信道等实现安全性。liboqs 官方定位是原型和实验用。
- 一台机器、一次运行。绝对数值会因机器而变，算法之间的比例更有参考价值。
- TLS 计算器只算了公钥密码部分。真实握手测出来，证书里的名字、扩展等字段加上 TLS 自身的开销约 1.6 KB（见 3.4）；真实证书还有 CT 签名。
- 真实握手是在回环接口上用 `tc netem` 模拟延迟：没有丢包、没有抖动，初始窗口是 Linux 默认的 10 个包。演示证书没有 CT 签名；OpenSSL 的 ClientHello 比浏览器的精简。
- 经典算法的"大小"取常见的线路编码（X25519 原始 32 字节、P-256 未压缩点 65 字节、RSA 用 DER）。ECDSA 签名按固定 64 字节 r‖s 计；证书里用 DER 编码会多约 7 字节。

---

## 7. 可以继续做的方向

- ~~**方案 B：真正的后量子 TLS 握手**~~：已完成，见 3.4。最后没用 oqs-provider，OpenSSL 3.5 已经原生支持。
- 在真实网络（两台云主机之间）上重复握手测量，看丢包和不同初始窗口的影响。
- 打开证书压缩（RFC 8879）对比：名字和扩展能压缩，但 ML-DSA 的公钥和签名看起来像随机数，几乎压不动。
- 在 ARM 设备（比如树莓派）上跑，看看没有 AVX2 时差距多大。
- 加入 HQC（需要在 liboqs 构建时开启）。
- 做一个"密码资产盘点"小工具：扫描代码库或 TLS 服务，找出 RSA / ECC 用法。
