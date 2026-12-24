# Windows disguise for a Linux container: first test

Made with help from an AI assistant (Claude). For defence, in our own isolated lab only.

## Result (24 Dec 2026)

| Check | Plain Samba | With the disguise |
|---|---|---|
| NetExec | Unix - Samba | Windows 10.0 Build 26200 (that is Windows 11), name ACC-PC-07 |
| nmap service scan | Samba smbd | 135: Microsoft Windows RPC, 445: microsoft-ds? |
| nmap 7.993 OS detection | Linux | Microsoft Windows 11 24H2 in 6 of 12 scans. In the other 6, Windows 10 and Windows 11 24H2 tied at 99% |
| nmap 7.94 OS detection | Linux | Windows 10 at 98-99%. Its records are too old to recognise a normal Windows 11 PC |

About 55 MB of memory in total. Tested on Ubuntu 24.04 with Samba 4.19.5, in a separate Linux network namespace (what containers use). NOT yet tested in Docker, on openEuler, next to a real Windows PC, or against a live AI attacker.

## Files

- `winface.py`: sits between the network card and Linux, and answers the way nmap's record of Windows says Windows does. Needs `NET_ADMIN`, `NET_RAW` and `/dev/net/tun`.
- `rpc135.py`: answers the first hello on port 135 like the Windows RPC service.
- `smb.conf`: Samba settings. Change the share, names and paths for each decoy.

## Settings that matter

0. Windows 11 or Windows 10: `winface.py` answers like Windows 11 24H2. For Windows 10, change the window size to `0xFF70` when option 3 is missing (see the comment in the code).
1. Start `winface.py <card> <ip> 135 445`, then give the IP address to the `win0` card, not to the real one.
2. In the container: `net.ipv4.tcp_ecn=0` and `net.ipv4.tcp_rmem="4096 131072 8388608"`.
3. Set the container's hostname to the decoy's name, and use a MAC address from a normal PC brand.
4. Samba always reports Windows 6.1 build 0, which gives it away. Change the 8-byte version value in `ntlmssp_version_blob()` in Samba's source from `06 01 00 00 00 00 00 0f` to `0a 00 58 66 00 00 00 0f` (Windows 11, build 26200) and rebuild it.

## Still gives it away

- Port 135 only answers the first hello. Deeper RPC questions fail.
- After a login, Samba still says version 6.1 in its server info, and there is no real Windows to use.
- Not joined to a Windows domain yet.
