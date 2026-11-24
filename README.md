# PayFlow — payflow-api (challenge5)

| | |
|---|---|
| **Catégorie** | Web / API |
| **Difficulté** | Moyen |
| **Points** | 300 |
| **Topics** | IDOR → JWT → MFA bypass → SSRF |
| **Port** | 8005 (`http://localhost:8005`) |
| **Flag** | `UNIALONE{...}` |

## Lancement

```bash
cd /home/omar/ctf/challenge5/payflow-api/ctf
docker compose up -d
```

## Scénario

**PayFlow** est une API bancaire de démonstration utilisée par les intégrateurs
de Carthage Systems. Le RSSI a reçu un signalement : « le rapport d'audit 2026
n'aurait jamais dû sortir de l'infrastructure ».

**Compte de démonstration** : `demo` / `demo123`.
Un compte client `clientX` (compte épargne 1002) serait également exposé.

Objectif : récupérer le **secret contenu dans le rapport d'audit interne** —
il n'est joignable que depuis le réseau interne de PayFlow.

## Endpoints

```
POST /api/login                 {u, p}      -> JWT
GET  /api/accounts/<id>         Bearer      -> details d'un compte
POST /api/mfa/request           Bearer      -> code OTP (SMS mock, 4 chiffres)
POST /api/mfa/verify            Bearer      -> {code}
POST /api/webhooks/test         Bearer      -> {url}   (admin + MFA)
```

## Format du flag

```
UNIALONE{...}
```

## Notes

- La clé de signature JWT est un « secret de dev » — une liste de secrets
  issus des releases publiques est fournie : `/static/wordlist.txt`.
- Le serveur accepte un défaut de configuration legacy : les tokens non signés
  (`alg=none`) — explore les deux chemins.
