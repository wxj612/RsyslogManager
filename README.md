# RsyslogManager
Syslog 服务端 + Web 管理界面 (Flask + SQLite,无前端依赖)。

## 运行
    pip install -r requirements.txt
    ADMIN_PASSWORD=yourpass python app.py     # 不设置则首次启动随机生成并打印
Web: http://host:8080 (用户 admin)。Syslog 收集: UDP+TCP 5514 (RFC3164/5424)。

环境变量: `WEB_PORT` `WEB_HOST` `SYSLOG_UDP_PORT` `SYSLOG_TCP_PORT` (设为 0 关闭) `SYSLOG_BIND` `SYSLOG_DB`。
使用 514 端口需 root 权限,或用 `iptables -t nat -A PREROUTING -p udp --dport 514 -j REDIRECT --to-ports 5514` 转发。

## 功能
仪表盘统计 / 多条件搜索 / 分页 / CSV 导出 / 实时日志 / 保留策略(天数+最大行数) / 批量删除 / 登录认证与改密。
