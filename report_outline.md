# 网络攻防综合实践课程设计报告提纲

## 封面

题目：文件包含漏洞扫描软件设计

## 目录

按学校格式生成。

## 1. 需求分析

本系统使用 Python 面向过程编程思想，实现对给定网址页面中的链接和表单提交地址进行扫描，并判断参数是否存在文件包含漏洞。如果存在漏洞，输出漏洞链接、参数、payload 和证据；如果不存在漏洞，输出未发现漏洞。

约束条件：

- 使用 Python 编写。
- 以函数划分子功能。
- 不直接使用 sqlmap 等漏洞扫描框架。
- 具备简单交互和命令行参数输入。
- 能展示测试步骤和结果。

## 2. 总体设计

主要模块：

- 输入模块：读取目标 URL、扫描深度、Cookie/DVWA 登录参数。
- HTTP 请求模块：发送 GET/POST 请求并维护会话。
- 页面解析模块：解析 a 标签链接和 form 表单。
- 候选提取模块：提取 URL 查询参数和表单字段。
- Payload 构造模块：把文件包含 payload 注入参数。
- 证据检测模块：匹配 `/etc/passwd`、`win.ini`、PHP filter 等响应特征。
- 输出模块：打印扫描摘要和漏洞详情，并可保存 JSON。

## 3. 详细设计

核心函数：

- `crawl()`：从起始 URL 开始爬取页面，收集带参数链接和表单。
- `parse_page()`：解析 HTML 中的链接和表单字段。
- `scan_candidate()`：对每个候选参数逐个注入 payload。
- `detect_evidence()`：根据响应内容判断是否包含敏感文件证据。
- `login_dvwa()`：自动登录 DVWA 并设置安全等级。
- `print_findings()`：输出扫描结果。

## 4. 编码说明

源代码目录：

```text
D:\tmp\file_include_scanner
```

核心文件：

```text
lfi_scanner.py
```

测试辅助文件：

```text
local_lfi_lab.py
```

## 5. 测试步骤和内容

靶场使用 DVWA：

```powershell
$env:DOCKER_CONFIG='D:\tmp\docker-config'
docker compose -f 'D:\tmp\dvwa\DVWA\compose.yml' -p dvwa up -d
```

访问：

```text
http://127.0.0.1:4280/setup.php
```

点击 `Create / Reset Database` 初始化数据库，使用 `admin/password` 登录，并将安全等级设为 `low`。

扫描命令：

```powershell
python .\lfi_scanner.py "http://127.0.0.1:4280/vulnerabilities/fi/?page=include.php" --dvwa-login --dvwa-security low
```

实际测试结果：

- 候选目标：1 个。
- 测试请求：4 个。
- 漏洞数量：1 个。
- 漏洞参数：`page`。
- Payload：`../../../../../../etc/passwd`。
- 证据类型：`unix_passwd`。
- 响应片段包含：`root:x:0:0:root:/root:/bin/bash`。

## 6. 课程设计总结

本设计完成了文件包含漏洞扫描软件的基本功能。程序能够爬取目标页面链接和表单，自动构造测试请求，识别典型本地文件包含漏洞，并输出可用于报告的漏洞证据。通过 DVWA 靶场测试，扫描器成功发现 low 安全级别下的文件包含漏洞。

不足之处：

- 当前证据匹配以典型敏感文件特征为主，对复杂过滤绕过支持有限。
- 深度爬取和登录态管理较简单。
- 后续可增加更多 payload、响应差异分析和图形界面。

## 7. 参考资料

- DVWA 官方项目：https://github.com/digininja/DVWA
- Python 官方文档：https://docs.python.org/3/
- OWASP File Inclusion：https://owasp.org/www-community/attacks/Path_Traversal
