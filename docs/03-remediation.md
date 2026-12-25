# Как исправлять типовые находки

Команды ниже — примеры для лаборатории. В боевой сети применяйте после
пилота на тестовом хосте, с резервной копией и окном обслуживания.

## 1. SMB: отключить SMBv1, включить обязательную подпись

Windows (PowerShell от администратора):

```powershell
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart
Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
```

Через GPO: `Computer Configuration → Policies → Windows Settings → Security
Settings → Local Policies → Security Options`:

- `Microsoft network server: Enable SMB1 protocol` → **Disabled**;
- `Microsoft network client: Enable SMB1 protocol` → **Disabled**;
- `Microsoft network server: Digitally sign communications (always)` → **Enabled**;
- `Microsoft network client: Digitally sign communications (always)` → **Enabled**
  (проверьте на пилотной группе: старые клиенты/МФУ могут отвалиться);
- `Network security: LAN Manager authentication level` → «Send NTLMv2 response
  only. Refuse LM & NTLM»; после аудита — ограничение NTLM.

Samba (`/etc/samba/smb.conf`):

```ini
[global]
server min protocol = SMB2_10
server signing = mandatory
```

Затем перезапустить `smbd` (или `smbcontrol all reload-config`). Перед
отключением SMBv1 проверьте, кто им реально пользуется: старые МФУ, сканеры,
NAS, Windows XP/2003.

Проверка: `nmap -p445 --script smb-protocols,smb2-security-mode <host>` — в
выводе нет `NT LM 0.12`/`SMBv1`, подпись `required`.

## 2. RDP и удалённое управление

- Закрыть 3389 на периметре; доступ — через VPN или промежуточный хост (jump
  host) с ограничением по IP.
- Включить NLA: GPO `Require user authentication for remote connections by using
  Network Level Authentication` → Enabled; локально:

```powershell
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' `
  -Name UserAuthentication -Value 1
```

- Убрать неконтролируемые TeamViewer/AnyDesk/VNC/Ammyy: либо запретить, либо
  перевести на корпоративный шлюз с MFA и журналированием.
- VNC без аутентификации — отключить или закрыть SSH-туннелем; обновить прошивку
  устройства.
- Устаревшие ОС (Windows 7/2008 R2/2012) — миграция; до миграции изолировать
  сегментом и запретить входящий SMB/RDP с других сегментов.

## 3. Анонимный FTP, Telnet, МФУ

- FTP с анонимным доступом и записью — отключить; использовать SFTP/FTPS или
  IPP/SMB с аутентификацией.
- Telnet — заменить SSH/HTTPS, сменить пароли по умолчанию, обновить прошивку.
- МФУ и принтеры вынести в отдельный VLAN; отключить FTP/Telnet/UPnP, обновить
  прошивку, сменить пароли веб-интерфейса; оставить IPP(S)/SMB с аутентификацией.
- 9100/raw-печать без аутентификации — ограничить ACL на сетевом оборудовании.

## 4. Базы данных

PostgreSQL (`postgresql.conf`):

```ini
listen_addresses = '192.0.2.10'   # только доверенный интерфейс, не '*' и не 0.0.0.0
ssl = on
```

`pg_hba.conf` — никаких `trust` для сети:

```text
# TYPE     DATABASE  USER  ADDRESS         METHOD
hostssl    all       app   192.0.2.0/24    scram-sha-256
host       all       all   127.0.0.1/32    scram-sha-256
```

Закрыть 5432/3306/1433 файрволом для всех, кроме приложений и админов; обновить
EOL-версии. Проверка: `nmap -p 5432 <host>` с недоверенного сегмента — порт
закрыт; `psql "host=... sslmode=require"` работает.

## 5. TLS и веб

- Отключить SSLv3, TLS 1.0/1.1, RC4, 3DES, экспортные шифры; оставить TLS 1.2+.

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
add_header Strict-Transport-Security "max-age=31536000" always;
add_header X-Content-Type-Options nosniff always;
add_header X-Frame-Options DENY always;
```

- Обновить nginx/Apache/IIS/Jetty/Tomcat/OpenSSL; убрать лишние методы
  (`TRACE`, `PUT`, `DELETE`), закрыть админки 8080/8081/8888.
- Проверка: `nmap -p443 --script ssl-enum-ciphers,http-methods,http-headers <host>`,
  `curl -I https://<host>/`.

## 6. SSH

`/etc/ssh/sshd_config.d/99-hardening.conf`:

```text
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
```

- Оставить современные KEX/шифры/MAC (проверить `ssh -Q kex`, `ssh -Q cipher`,
  `ssh -Q mac`), обновить OpenSSH/Dropbear.
- Проверка: `sshd -t`, `nmap -p22 --script ssh2-enum-algos <host>`,
  вход по ключу.

## 7. SNMP и сетевое оборудование

- SNMPv3 с `authPriv`; если невозможно — v2c с сложным community, ACL только
  с хостов мониторинга, запрет SNMP с других адресов.
- Убрать `public`/`private`; ограничить доступ к веб-интерфейсу и Telnet
  management-VLAN; обновить прошивки.
- Проверка: `snmpwalk -v2c -c <community> <host>` с недоверенного хоста не
  отвечает.

## 8. Порядок работ

1. **P0** (эксплуатируется сейчас): изолировать узел/закрыть порт на МЭ,
   отключить анонимный FTP/Telnet, убрать СУБД из сети, затем плановое
   обновление.
2. **P1**: миграция EOL-ОС, ограничение RDP/VNC/TeamViewer, отзыв SSLv3.
3. **P2**: SMB-подпись, отключение SMBv1 везде, обновление ПО, SSH/SNMP.
4. **P3**: security-заголовки, баннеры, NETBIOS/LLMNR.

После исправлений — повторный безопасный скан тех же хостов и отметка в
`templates/findings.csv`.
