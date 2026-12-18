# Laboratório de Força Bruta com Medusa



\# Laboratório de Força Bruta com Medusa



Projeto prático de auditoria de segurança em ambiente controlado, usando Kali Linux, Medusa e Hydra contra alvos vulneráveis (Metasploitable 2 e DVWA), todos em containers Docker na rede `lab-net`.



\*\*Aviso:\*\* os testes foram feitos somente nesse laboratório local. Não use essas técnicas em sistemas de terceiros.



\## Ambiente

\- Windows 11 com Docker Desktop (backend WSL2)

\- Kali Linux (`kalilinux/kali-rolling`) com Medusa 2.3 e Hydra 9.9

\- Metasploitable 2 (`tleemcjr/metasploitable2`) em `172.18.0.10`

\- DVWA (`vulnerables/web-dvwa`) em `172.18.0.2`, nível Low



Detalhes em \[docs/ambiente.md](docs/ambiente.md).



\## Resultados



| Ataque | Serviço | Resultado |

|---|---|---|

| Força bruta | FTP (21) | Credencial válida `msfadmin:msfadmin` (\[detalhes](docs/01-ftp.md)) |

| Força bruta em formulário | DVWA (80) | Credencial válida `admin:password` (\[detalhes](docs/02-dvwa.md)) |

| Enumeração e password spraying | SMB (445) | Sessão anônima e usuários listados; `Password123` não aceita; controle com `msfadmin` (\[detalhes](docs/03-smb.md)) |



\## Principais aprendizados

\- O `F=` no Hydra gerou falsos positivos quando a sessão não estava autenticada. Usar `S=` com a mensagem de sucesso foi mais confiável.

\- Um controle com credencial conhecida valida o módulo antes de concluir que um spraying não encontrou nada.

\- Credenciais padrão e serviços em texto claro (FTP, Telnet) são falhas graves e fáceis de explorar.



\## Mitigação

Recomendações completas em \[docs/04-mitigacao.md](docs/04-mitigacao.md). Em resumo: trocar credenciais padrão, substituir FTP e Telnet por alternativas criptografadas, limitar tentativas de login, aplicar MFA, desativar sessões anônimas no Samba e monitorar logs.



\## Estrutura

\- `docs/`: documentação de cada etapa

\- `evidencias/`: saídas das ferramentas

\- `wordlists/`: listas simples de usuários e senhas

\- `images/`: capturas de tela

