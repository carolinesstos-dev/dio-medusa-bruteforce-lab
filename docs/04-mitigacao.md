\# Recomendações de mitigação



Esta seção resume as medidas que impediriam ou dificultariam os ataques testados no laboratório.



\## FTP (porta 21)

\- \*\*Problema:\*\* credencial padrão (`msfadmin:msfadmin`) e transmissão de senha em texto claro.

\- \*\*Mitigação:\*\* trocar credenciais padrão, desativar contas de sistema sem uso e substituir FTP por SFTP ou FTPS.



\## Formulário web (DVWA)

\- \*\*Problema:\*\* nenhum limite de tentativas e senha fraca (`admin:password`).

\- \*\*Mitigação:\*\* limitar tentativas por IP e por conta, bloquear temporariamente após falhas, exigir CAPTCHA após falhas consecutivas, adotar senhas fortes e bloquear senhas em listas comuns.



\## SMB (porta 445)

\- \*\*Problema:\*\* sessão anônima permitida, lista de usuários exposta e compartilhamento `tmp` acessível sem senha.

\- \*\*Mitigação:\*\* desativar sessões anônimas e a enumeração de usuários, restringir compartilhamentos, remover contas de sistema desnecessárias e aplicar política de bloqueio de conta.



\## Medidas gerais

\- \*\*Autenticação em dois fatores\*\* em todos os serviços expostos.

\- \*\*Monitoramento de logs\*\* com alerta para volume anormal de falhas de login, inclusive password spraying (muitas contas, uma senha).

\- \*\*Desativar serviços desnecessários.\*\* O scan do alvo mostrou mais de 20 portas abertas, incluindo Telnet, VNC e uma porta com shell de root (1524), o que amplia muito a superfície de ataque.

\- \*\*Atualizar softwares.\*\* Versões como vsftpd 2.3.4 e Samba 3.0.20 são antigas e têm vulnerabilidades conhecidas.

