# Segurança e privacidade

## Qual acesso estou concedendo?

A versão 1.2 inclui a exceção documentada `com.apple.security.temporary-exception.files.absolute-path.read-only` com o único caminho `/`. Isso amplia a leitura padrão da sandbox para permitir a análise sem escolher uma pasta. O bundle mantém `com.apple.security.app-sandbox`, `com.apple.security.files.user-selected.read-write` e `com.apple.security.files.bookmarks.app-scope`. O macOS concede leitura e escrita nos itens selecionados. Um bookmark local pode guardar essa autorização para um disco escolhido. O app o associa ao identificador do volume e confere novamente a montagem ao abrir. Escolher o disco inteiro concede um escopo mais amplo do que escolher uma pasta. O sistema mantém suas demais proteções de privacidade.

As permissões de cliente e servidor de rede estão ausentes. A distribuição contém um executável, um ícone, o Info.plist e a assinatura. Nenhum SDK de terceiros, helper Docker, plug-in, WebView, extensão do sistema, mecanismo de atualização, sincronização ou telemetria acompanha o bundle. A política se aplica ao processo do DiscoLume. O macOS, o painel de escolha de arquivos, o Terminal usado para clonar o repositório e outros aplicativos seguem suas próprias políticas.

O scanner usa metadados locais, evita montagens remotas conhecidas e não atravessa links ou pontos de montagem durante a varredura. A política de I/O desativa a materialização de arquivos sob demanda. A revisão de conteúdo abre apenas arquivos regulares residentes, confere os metadados antes e depois e lê em blocos sob limites explícitos. O mapa mantém nomes, caminhos, metadados e tamanhos em um banco SQLite temporário privado, descartado ao liberar o índice. O conteúdo dos arquivos não integra o índice. O macOS pode manter suas preferências de janela e do seletor de arquivos.

## Risco de limpeza e recuperação

A limpeza rápida aceita apenas as categorias e os caminhos descritos no README. Exige arquivo regular pertencente ao usuário, um único link, metadados compatíveis e idade suficiente. Na confirmação, confere a identidade e captura o arquivo em uma pasta temporária dentro do diretório de origem. Só então solicita a movimentação à Lixeira do macOS. Erros por item aparecem no resultado. Se houver falha na restauração da captura, a mensagem informa o caminho de recuperação.

A exclusão manual exige marcação explícita e confirmação após a prévia dos caminhos. Cada operação confere o arquivo selecionado, recusa links e confere indicadores conhecidos de bancos e discos virtuais. Um formato desconhecido pode conter dados importantes. A exclusão bem-sucedida remove a entrada do sistema de arquivos sem passar pela Lixeira. Para recuperar seu conteúdo, é preciso recorrer a outra cópia disponível. O comando do Finder abre a pasta ou destaca o arquivo selecionado.

Antes de encerrar a sessão, guarde o caminho apresentado se quiser restaurar algum item. Abra a Lixeira no Finder e mova o arquivo para a origem. Se o app ou o Mac encerrar abruptamente durante a movimentação, procure na pasta de origem um subdiretório oculto com prefixo `.DiscoLume-`. Use **⌘⇧.** no Finder para ver arquivos ocultos. A aplicação nunca esvazia a Lixeira.

## Cobertura da versão 1.2

As três análises percorrem diretórios fisicamente locais, com acesso no nível do usuário. O app não solicita privilégios de administrador. O macOS pode exigir uma decisão sua em **Ajustes do Sistema → Privacidade e Segurança → Acesso Total ao Disco** para algumas áreas. Mesmo com sua autorização, permissões Unix, proteções do sistema, mídia desmontada e arquivos sob demanda podem tornar a cobertura parcial. [Documentação da Apple](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox)

O teste de assinatura compara todos os entitlements e seus valores. Um controle descartável fora do contêiner comprova leitura sem seletor e recusa de abertura para escrita. O teste de rede continua conferindo a recusa de conexão e escuta TCP. A autorização de leitura segue o mecanismo publicado pela Apple. [Exceções de acesso a arquivos no App Sandbox](https://developer.apple.com/library/archive/documentation/Miscellaneous/Reference/EntitlementKeyReference/Chapters/AppSandboxTemporaryExceptionEntitlements.html)

## Verificações da versão 1.1

Um processo de teste assinado com as permissões da versão 1.1 descobriu o disco principal neste Mac e acionou pelo código da barra lateral uma varredura limitada de oito entradas. Nenhum seletor foi necessário. Outra prova gravou uma autorização para um diretório de teste e a resolveu em uma segunda execução com a mesma assinatura.

O Finder aceitou o pedido de abrir uma pasta de teste. Com a mesma sandbox, a seleção manual apagou apenas o arquivo marcado e a atualização manteve o arquivo vizinho. Os testes também cobrem substituição de arquivos, bloqueios de dados reconhecidos de banco e Docker, volumes externos com múltiplas partições, montagem somente leitura e UUIDs ausentes ou duplicados. Os casos de volumes externos usaram dados simulados. Não havia disco externo físico montado na validação desta versão.

## Evidência da versão 1.0

- Treze testes automatizados no macOS em Apple Silicon cobriram a varredura, links, arquivos esparsos, cobertura parcial e cancelamento, regras de limpeza, substituição após a prévia, movimentação de uma amostra à Lixeira e restauração manual, leitura do inventário Docker, proteções de banco, detecção por hash e EICAR.
- A assinatura do bundle instalado passou por `codesign --verify --deep --strict`. As únicas duas permissões eram as listadas acima. O teste de sockets permitiu conectar e escutar em loopback no controle. O macOS respondeu `EPERM` nas duas operações da amostra assinada com as permissões do DiscoLume.
- A inspeção local do bundle instalado usou YARA 4.5.4 com as regras `XProtect.yara` da Apple, versão de definições 5377. Nenhuma das quatro entradas de arquivo acionou uma regra. Foi uma verificação estática local. Ela não equivale a uma execução de todos os componentes do XProtect, auditoria independente, notarização ou garantia contra malware novo.
- A janela do aplicativo empacotado exibiu uma varredura de volume local com mapa, tamanhos e indicação de cobertura parcial. Em uma segunda prova, um executável de teste assinado com as permissões do app encontrou um log sintético elegível em seu diretório temporário, moveu o arquivo à Lixeira e restaurou os mesmos bytes ao caminho original. A prova cobre esse volume e essas permissões.
- A importação Docker e o comportamento do exportador foram exercitados com dados de teste e transporte Unix simulado. O daemon real do Docker Desktop estava indisponível nesta verificação. Nenhuma imagem, contêiner ou volume foi alterado.

## Verificar a distribuição

Compare o ZIP com o SHA-256 publicado junto da mesma versão. Isso permite conferir integridade. A v1.0 usa assinatura ad hoc local. Para inspecionar as permissões no macOS atual:

```sh
codesign -d --entitlements - --xml "$HOME/Applications/DiscoLume.app"
```

O verificador do projeto compara o conjunto inteiro de permissões e os arquivos presentes no bundle com a lista permitida. O teste de rede cria apenas um servidor temporário em loopback. As chamadas de socket pertencem ao programa de teste e não são incorporadas ao aplicativo.

O projeto aceita relatos com versão, passos, resultado e, se possível, uma pasta de exemplo com dados fictícios. Remova nomes de usuário, caminhos privados, inventários reais e amostras de malware antes de abrir uma discussão pública.
