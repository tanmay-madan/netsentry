# Dataset notes: NSL-KDD

NSL-KDD (Tavallaee et al., 2009) is a cleaned version of KDD Cup 1999: duplicate records removed,
and test records weighted towards harder examples. Each row is one network connection.

| Split | Connections | Normal | DoS | Probe | R2L | U2R |
|---|---|---|---|---|---|---|
| KDDTrain+ | 125,973 | 67,343 | 45,927 | 11,656 | 995 | 52 |
| KDDTest+ | 22,544 | 9,711 | 7,458 | 2,421 | 2,887 | 67 |

## Features (41)
- **Basic:** duration, protocol, service, flag, bytes in each direction, land, wrong fragments, urgent packets.
- **Content:** failed logins, logged in, root shell, file creations, shells, "hot" indicators.
- **Time-based traffic (last 2 seconds):** connections to the same host / service, SYN and REJ error rates.
- **Host-based traffic (last 100 connections):** how many went to this host or service, and their error rates.

## The attack families
- **DoS:** flood or crash a service (neptune = SYN flood, smurf, teardrop, back).
- **Probe:** reconnaissance (portsweep, ipsweep, nmap, satan).
- **R2L:** an outside attacker gaining local access (guess_passwd, warezmaster, imap).
- **U2R:** a local user gaining root (buffer_overflow, rootkit, perl).
