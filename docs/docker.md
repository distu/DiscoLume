# Inventário Docker offline

A aba Docker lê uma captura JSON local de até 8 MiB. O DiscoLume não inicia
processos para consultar o Docker, não usa sockets e não remove imagens,
contêineres, volumes nem dados de bancos.

## Gerar a captura

No Terminal, fora do DiscoLume, execute o exportador com Python 3 em
`/usr/bin/python3` e forneça o socket Unix de uma instância que roda neste Mac.

```sh
./Scripts/export-docker-inventory.sh --local-socket "$HOME/.docker/run/docker.sock" > "$HOME/Downloads/docker-inventory.json"
```

No Colima, troque o caminho por
`"$HOME/.colima/default/docker.sock"` ou pelo caminho canônico de outro perfil
local. Use o socket próprio do runtime. Um proxy atrás de um socket local é
indistinguível no nível do transporte, por isso use esta opção somente com o
runtime local indicado. O exportador aceita os caminhos específicos por
usuário, rejeita links simbólicos e ignora contextos Docker, `DOCKER_HOST`,
URLs TCP e endpoints SSH. Usa apenas leituras HTTP da API v1.44 pelo socket
Unix selecionado. Saída vazia com código diferente de zero indica falha.
Importe o arquivo resultante pela aba Docker.

A captura compara duas leituras das listas de imagens, imagens dangling e
contêineres em todos os estados. Entre elas, confere os metadados de cada
imagem pelo ID integral. Docker não oferece uma transação única para essas
consultas. Mudanças que ocorram e sejam revertidas entre as leituras podem
passar despercebidas. Descarta divergências observadas. Exporta somente IDs,
tags, digests, tamanhos, relações de camadas e um indicador de banco. Valores
de variáveis de ambiente e metadados brutos de configuração ficam fora do
arquivo. Tags podem identificar projetos privados.

## Interpretar o resultado

- **Para revisão** indica que nenhum contêiner da captura usa o ID. A imagem
  também precisa ter tag e digest de um repositório reconhecido de Alpine,
  BusyBox ou Hello World, além de satisfazer as checagens de linhagem.
- **Em uso** indica referência pelo ID em um contêiner, inclusive parado.
- **Protegida** indica um sinal de banco de dados, relação com uma imagem
  identificada como banco ou uso como base de outra imagem na captura.
- **Desconhecida** cobre imagens sem nome, dangling sem sinal identificado
  de banco, origem ambígua ou metadados insuficientes. Ficam fora da lista de
  sugestão.

A marca dangling é a classificação informada pelo daemon. Imagens sem tags
podem continuar referenciadas por digest, por ID ou por contêineres antigos.
A análise de bancos usa metadados e linhagem visíveis na captura. Ela não
inspeciona o conteúdo das camadas nem autentica a origem dos digests locais.
Na importação, uma captura incompleta, com mais de uma hora ou mais de um minuto
no futuro suspende as sugestões. Para atualizar um relatório aberto, gere e importe
outra captura. Antes de agir no Docker, reveja o ID na mesma instância
e confira também os projetos Compose e builds que possam depender da imagem.
O tamanho exibido inclui possíveis camadas compartilhadas.
