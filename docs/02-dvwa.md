\# Ataque de força bruta em formulário web (DVWA)



\## Alvo

\- Aplicação: DVWA (Damn Vulnerable Web Application), nível de segurança \*\*Low\*\*

\- Host: 172.18.0.2 (container `dvwa`, rede `lab-net`)

\- Página: `/vulnerabilities/brute/`



\## Ferramenta

\- Hydra v9.9 (instalado no Kali, porque a sintaxe de formulário com cookie de sessão ficou mais simples nele)



\## Comando utilizado

&#x20;   hydra -l admin -P wordlists/senhas.txt 172.18.0.2 http-get-form "/vulnerabilities/brute/:username=^USER^\&password=^PASS^\&Login=Login:H=Cookie\\: PHPSESSID=<PHPSESSID>; security=low:S=Welcome to the password protected area" -V -o evidencias/dvwa.log



\## Resultado

\- Credencial válida encontrada: `admin:password`

\- Das 5 combinações testadas, só `password` foi aceita.



\## Validação

&#x20;   curl -s -o /dev/null -w "%{http\_code}\\n" -H "Cookie: PHPSESSID=<PHPSESSID>; security=low" "http://172.18.0.2/vulnerabilities/brute/?username=admin\&password=password\&Login=Login"



O código retornado foi `200`, confirmando o acesso autenticado.



\## Problemas encontrados durante o teste



\*\*1. Falso positivo com `F=`.\*\* Na primeira tentativa usei a condição de falha (`F=Username and/or password incorrect`). O Hydra marcou as cinco senhas como válidas. A causa: quando a sessão não está autenticada, o DVWA redireciona para o login, e a página de redirecionamento não contém o texto de erro, então o Hydra interpreta toda tentativa como sucesso. Por isso passei a usar `S=` (condição de sucesso), que só aceita a resposta com `Welcome to the password protected area`.



\*\*2. Sessão não autenticada.\*\* Os primeiros logins falharam porque o banco do DVWA não estava configurado. Os logs do container (`docker logs dvwa`) mostram os `302` para o login até a criação do banco, em `setup.php`. Depois disso, o login funcionou.



\## Mitigação

\- Limitar tentativas de login por IP e por conta, com bloqueio temporário.

\- Exigir CAPTCHA após falhas consecutivas.

\- Adotar senhas fortes e bloquear senhas em listas comuns.

\- Implementar autenticação em dois fatores.

\- Monitorar logs e alertar sobre volume anormal de falhas.



\## Observação de segurança

O `PHPSESSID` foi substituído por `<PHPSESSID>` nesta documentação, porque ele dá acesso à sessão enquanto estiver válido.

