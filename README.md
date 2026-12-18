HEAD
# Laborat�rio de For�a Bruta com Medusa



\# Laborat�rio de For�a Bruta com Medusa



Projeto pr�tico de auditoria de seguran�a em ambiente controlado, usando Kali Linux, Medusa e Hydra contra alvos vulner�veis (Metasploitable 2 e DVWA), todos em containers Docker na rede `lab-net`.



\*\*Aviso:\*\* os testes foram feitos somente nesse laborat�rio local. N�o use essas t�cnicas em sistemas de terceiros.



\## Ambiente

\- Windows 11 com Docker Desktop (backend WSL2)

\- Kali Linux (`kalilinux/kali-rolling`) com Medusa 2.3 e Hydra 9.9

\- Metasploitable 2 (`tleemcjr/metasploitable2`) em `172.18.0.10`

\- DVWA (`vulnerables/web-dvwa`) em `172.18.0.2`, n�vel Low



Detalhes em \[docs/ambiente.md](docs/ambiente.md).



\## Resultados



| Ataque | Servi�o | Resultado |

|---|---|---|

| For�a bruta | FTP (21) | Credencial v�lida `msfadmin:msfadmin` (\[detalhes](docs/01-ftp.md)) |

| For�a bruta em formul�rio | DVWA (80) | Credencial v�lida `admin:password` (\[detalhes](docs/02-dvwa.md)) |

| Enumera��o e password spraying | SMB (445) | Sess�o an�nima e usu�rios listados; `Password123` n�o aceita; controle com `msfadmin` (\[detalhes](docs/03-smb.md)) |



\## Principais aprendizados

\- O `F=` no Hydra gerou falsos positivos quando a sess�o n�o estava autenticada. Usar `S=` com a mensagem de sucesso foi mais confi�vel.

\- Um controle com credencial conhecida valida o m�dulo antes de concluir que um spraying n�o encontrou nada.

\- Credenciais padr�o e servi�os em texto claro (FTP, Telnet) s�o falhas graves e f�ceis de explorar.



\## Mitiga��o

Recomenda��es completas em \[docs/04-mitigacao.md](docs/04-mitigacao.md). Em resumo: trocar credenciais padr�o, substituir FTP e Telnet por alternativas criptografadas, limitar tentativas de login, aplicar MFA, desativar sess�es an�nimas no Samba e monitorar logs.



\## Estrutura

\- `docs/`: documenta��o de cada etapa

\- `evidencias/`: sa�das das ferramentas

\- `wordlists/`: listas simples de usu�rios e senhas

\- `images/`: capturas de tela


# 🛡️ Auditoria de Autenticação, Força Bruta e Mitigação (Medusa, Kali Linux & Laboratório Isolado)

> ⚠️ **Aviso Ético e Educacional:** Todos os testes, scripts e configurações deste repositório foram desenvolvidos exclusivamente para fins educacionais em ambiente **100% isolado e controlado** (`127.0.0.1` / rede interna Docker `172.28.0.0/24`), como entrega prática do desafio da **DIO (Digital Innovation One)**. Nunca execute testes de autenticação em sistemas sem autorização prévia e formal.

---

## 📋 Sobre o Projeto

Este projeto implementa, executa e documenta cenários práticos de **auditoria de credenciais**, **ataques simulados de força bruta**, **automação em formulário web (DVWA)**, **enumeração de usuários + password spraying (SMB)** e **validação de medidas de mitigação**.

### Adaptação de Infraestrutura (Sem VMs Pesadas)
O laboratório tradicional utiliza duas máquinas virtuais no VirtualBox (**Kali Linux** + **Metasploitable 2**), exigindo entre **20 GB e 30 GB** de disco. Para viabilizar a execução em máquinas com espaço limitado — mantendo fidelidade técnica aos protocolos e comandos do **Medusa** — o projeto oferece **duas modalidades equivalentes**:

1. **Laboratório Local Ultra-Leve em Python 3.12 (`scripts/`):** simula servidores reais em `127.0.0.1` (FTP, formulário HTTP estilo DVWA e serviço de autenticação/enumeração SMB) nos modos **vulnerável** e **mitigado**, executando as auditorias e gerando evidências reais em `logs/`.
2. **Laboratório Containerizado (`docker/`):** arquivos `docker-compose.yml` e `run-medusa-lab.sh` prontos para rodar **Kali Linux + Medusa + Nmap + DVWA + FTP + Samba** em rede Docker interna (`internal: true`) ou no **GitHub Codespaces** (0 MB no disco local).

---

## 🏗️ Arquitetura do Laboratório

![Arquitetura do Laboratório](images/architecture.svg)

| Componente | Endereço (Python Local) | Endereço (Docker Interno) | Função |
| :--- | :--- | :--- | :--- |
| **Auditor / Atacante** | `127.0.0.1` (`audit_tool.py`) | `172.28.0.10` (`kali-attacker` + `medusa`) | Execução das wordlists e coleta de evidências |
| **Alvo FTP** | `127.0.0.1` (porta dinâmica) | `172.28.0.21:21` (`ftp-target`) | Autenticação `USER`/`PASS` e bloqueio `421` |
| **Alvo Web (DVWA)** | `127.0.0.1` (porta dinâmica) | `172.28.0.20:80` (`dvwa-target`) | Formulário `/login.php` (`POST`) e proteção CSRF/429 |
| **Alvo SMB / Auth** | `127.0.0.1` (porta dinâmica) | `172.28.0.22:445` (`smb-target`) | Enumeração de usuários e *Password Spraying* |

---

## 📂 Estrutura do Repositório

```text
dio-medusa-bruteforce-lab/
├── docker/
│   ├── docker-compose.yml       # Rede interna isolada (Kali, DVWA, FTP, Samba)
│   └── run-medusa-lab.sh        # Playbook completo com Nmap e Medusa
├── images/
│   └── architecture.svg         # Diagrama da arquitetura e fluxos ataque x defesa
├── logs/
│   ├── 01_ftp_audit.log         # Evidência: força bruta FTP (modo vulnerável)
│   ├── 02_dvwa_web_audit.log    # Evidência: automação DVWA (modo vulnerável)
│   ├── 03_smb_spraying.log      # Evidência: enumeração + password spraying
│   └── 04_mitigation_validation.log # Evidência: validação das defesas aplicadas
├── scripts/
│   ├── lab_servers.py           # Servidores de laboratório (vulnerável vs. mitigado)
│   └── audit_tool.py            # Executor automatizado das auditorias e relatórios
├── wordlists/
│   ├── users.txt                # Lista controlada de usuários de teste (10 entradas)
│   ├── passwords.txt            # Lista de senhas comuns/fracas (13 entradas)
│   └── spray_passwords.txt      # Senhas sazonais/padrão para Password Spraying (4 entradas)
└── README.md
```

---

## 🧪 Wordlists Utilizadas

As wordlists foram mantidas enxutas e didáticas para execução rápida e auditável:
- [`wordlists/users.txt`](wordlists/users.txt): usuários comuns de laboratório e contas corporativas simuladas (`root`, `admin`, `msfadmin`, `user`, `postgres`, `caroline`, `support`, `backup`, etc.).
- [`wordlists/passwords.txt`](wordlists/passwords.txt): senhas fracas clássicas (`123456`, `password`, `admin123`, `msfadmin`, `P@ssw0rd!`, etc.).
- [`wordlists/spray_passwords.txt`](wordlists/spray_passwords.txt): senhas previsíveis típicas de ambientes corporativos (`Welcome2026!`, `Winter2026!`, `Empresa@123`, `Mudar@123`).

---

## ⚔️ Cenários Executados e Resultados

### 1. Força Bruta em FTP
- **Objetivo:** testar combinações de `users.txt` × `passwords.txt` contra um servidor FTP sem limite de tentativas.
- **Comando equivalente no Medusa:**
  ```bash
  medusa -h 172.28.0.21 -U wordlists/users.txt -P wordlists/passwords.txt -M ftp -t 4 -f
  ```
- **Resultado observado (modo vulnerável — [`logs/01_ftp_audit.log`](logs/01_ftp_audit.log)):**
  - **117 tentativas** em `0.516s` (`0` bloqueios).
  - **3 credenciais válidas descobertas:** `msfadmin:msfadmin`, `user:user`, `postgres:postgres`.
- **Validação pós-mitigação ([`logs/04_mitigation_validation.log`](logs/04_mitigation_validation.log)):**
  - Com **Account Lockout (3 falhas)** + **Rate Limiting**, o teste para `msfadmin` foi interrompido na **3ª tentativa** com resposta `421 Account temporarily locked after repeated failures.` (`0` credenciais expostas).

---

### 2. Automação de Tentativas em Formulário Web (DVWA)
- **Objetivo:** automatizar requisições `POST /login.php` analisando redirecionamentos (`HTTP 302 -> /index.php`) versus falha (`HTTP 200` com `"Login failed"`).
- **Comando equivalente no Medusa:**
  ```bash
  medusa -h 172.28.0.20 -u admin -P wordlists/passwords.txt -M http \
    -m DIR:/login.php \
    -m FORM:"username=^USER^&password=^PASS^&Login=Login" \
    -m DENY-SIGNAL:"Login failed" -t 2 -f
  ```
- **Resultado observado (modo vulnerável — [`logs/02_dvwa_web_audit.log`](logs/02_dvwa_web_audit.log)):**
  - **2 tentativas** em `0.063s`.
  - **Credencial descoberta:** `admin:password`.
- **Validação pós-mitigação ([`logs/04_mitigation_validation.log`](logs/04_mitigation_validation.log)):**
  - Com validação de **token anti-CSRF (`user_token`)** e bloqueio HTTP `429`, a automação foi barrada já na **1ª tentativa** com `HTTP 403 CSRF token validation failed`.

---

### 3. Enumeração de Usuários e Password Spraying (SMB)
- **Objetivo:** demonstrar a diferença entre força bruta tradicional (muitas senhas para 1 usuário) e **Password Spraying** (1 senha comum testada contra todos os usuários válidos por rodada).
- **Comando equivalente no Medusa:**
  ```bash
  medusa -h 172.28.0.22 -U wordlists/users.txt -p Welcome2026! -M smbnt -t 2
  ```
- **Resultado observado (modo vulnerável — [`logs/03_smb_spraying.log`](logs/03_smb_spraying.log)):**
  - **Usuários enumerados:** `admin`, `msfadmin`, `caroline`, `support`, `backup`.
  - **20 tentativas** em `0.015s`.
  - **3 contas comprometidas:** `caroline:Welcome2026!`, `support:Welcome2026!`, `backup:Winter2026!`.
- **Lição crítica observada no modo mitigado ([`logs/04_mitigation_validation.log`](logs/04_mitigation_validation.log)):**
  - A enumeração foi bloqueada (`ENUM_DISABLED`), porém o *Password Spraying* com `Welcome2026!` (rodada 1) e `Winter2026!` (rodada 2) **ainda comprometeu as mesmas 3 contas antes que o limite de 3 falhas por usuário fosse atingido** (`blocked=16` apenas nas rodadas seguintes).
  - **Conclusão técnica:** *Account Lockout* sozinho **não** impede *Password Spraying* bem calibrado; é indispensável combinar **senhas fortes/lista de senhas banidas**, **MFA** e **correlação de logs por IP de origem**.

---

## 🛡️ Recomendações de Mitigação

| Superfície | Vulnerabilidade Identificada | Medidas de Mitigação Recomendadas |
| :--- | :--- | :--- |
| **FTP** | Texto claro, senhas padrão, sem limite de falhas | Migrar para **SFTP/SSH** com chaves assimétricas; desabilitar contas padrão (`msfadmin`); aplicar `Fail2Ban` e bloqueio temporário por IP/usuário. |
| **Aplicação Web (DVWA)** | Formulário sem token anti-CSRF, sem rate limit | Implementar **token CSRF** por requisição, **rate limiting** (`HTTP 429`), **backoff exponencial**, **MFA** e WAF/CAPTCHA após falhas consecutivas. |
| **SMB / Diretório** | Enumeração de contas e senhas sazonais previsíveis | Desabilitar enumeração anônima (`RestrictAnonymous`), aplicar **política de senhas banidas** (bloquear `Welcome2026!`, etc.), **MFA** e monitoramento SIEM para múltiplas falhas vindas de um mesmo IP (*spraying*). |

---

## ▶️ Como Reproduzir

### Opção A — Localmente com Python 3.12 (sem Docker e sem VMs)
```bash
git clone https://github.com/carolinesstos-dev/dio-medusa-bruteforce-lab.git
cd dio-medusa-bruteforce-lab
python scripts/audit_tool.py --run-all
```
Os resultados completos serão gravados na pasta `logs/`.

### Opção B — Com Docker Desktop ou GitHub Codespaces (Kali + Medusa reais)
```bash
cd docker
docker compose up -d
docker exec -it lab-kali-attacker bash -c "apt update && apt install -y medusa nmap && bash /opt/lab/run-medusa-lab.sh"
```

---

## 📚 Referências Oficiais
- [Kali Linux – Site Oficial](https://www.kali.org/)
- [Medusa – Documentação Oficial](http://www.foofus.net/jmk/medusa/medusa.html)
- [DVWA – Damn Vulnerable Web Application](http://www.dvwa.co.uk/)
- [Nmap – Manual Oficial](https://nmap.org/book/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
7f3d48601b925765a39f2c62c6befcf5ee7fdff0
