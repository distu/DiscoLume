# DiscoLume

Descubra o que ocupa espaço no Mac. Clique no disco principal ou em um HD externo na barra lateral, depois entre nos maiores blocos do mapa até chegar ao arquivo. Você pode abrir a pasta no Finder ou marcar arquivos para excluir.

**O aplicativo funciona offline.** O macOS executa o DiscoLume em App Sandbox, sem as permissões de cliente ou servidor de rede. O acesso vem da pasta ou do volume que você autoriza. O app dispensa conta, telemetria, atualizador, serviço em segundo plano, privilégios de administrador e Acesso Total ao Disco.

![Mapa do DiscoLume com seis pastas fictícias. Vídeos é a maior, seguida de Fotografias.](docs/mapa.png)

*Interface nativa com uma pasta de demonstração. A área de cada bloco representa os bytes alocados no volume.*

## Instalar e abrir

O código usa Swift, SwiftUI e os frameworks do macOS, sem pacotes Swift externos. Para compilar, use macOS 14 ou posterior com Xcode ou Command Line Tools compatíveis com Swift 5.9 ou posterior.

```sh
git clone https://github.com/distu/DiscoLume.git
cd DiscoLume
./Scripts/install.sh
open "$HOME/Applications/DiscoLume.app"
```

O instalador compila no Mac, assina o bundle localmente, confere o conteúdo e instala em `~/Applications`. A primeira análise é uma boa hora para escolher uma pasta pequena e conhecida. A clonagem usa internet. A compilação com o SDK já instalado e o uso do app funcionam offline.

Há também um ZIP para Apple Silicon com SHA-256 na [página de versões](https://github.com/distu/DiscoLume/releases). O bundle usa assinatura **ad hoc** e não tem notarização da Apple. Para quem recebe um alerta do Gatekeeper, a opção documentada é revisar o código e compilar localmente com o comando acima. A instalação testada foi em Apple Silicon.

## Explorar o disco

- **Discos na barra lateral.** A lista acompanha a conexão e a ejeção de volumes locais visíveis. Clique no disco para iniciar a varredura com as permissões disponíveis. Quando a raiz está bloqueada, o seletor do macOS já abre no volume correspondente. Se a análise vier parcial por falta de acesso, clique na chave ao lado do disco para autorizá-lo. Para volumes com identidade persistente, o app tenta guardar essa autorização para os próximos cliques. O menu de contexto oferece **Esquecer autorização salva**. No disco de inicialização APFS, a varredura começa no volume de dados, que contém as pastas de usuários. Use **Escolher pasta** para conceder acesso mais restrito.
- **Finder.** Dentro de uma pasta, clique em **Abrir no Finder**. No inspetor de um arquivo, **Mostrar no Finder** seleciona esse item na pasta de origem.
- **Exclusão definitiva.** Marque os arquivos desejados na lista da pasta, na busca ou no inspetor. Clique em **Revisar** para conferir os caminhos e confirme **Excluir permanentemente**. Essa ação ignora a Lixeira e não tem desfazer no app. Cada resultado aparece individualmente. A atualização da análise limpa as marcações. Só arquivos regulares elegíveis podem ser marcados. Links, diretórios e dados reconhecidos de Docker, bancos e máquinas virtuais são protegidos.

- **Mapa e navegação.** Um clique abre uma pasta. Use o caminho no topo para voltar. Os 40 maiores itens com espaço alocado ganham blocos individuais. Os demais dividem a área de “Outros” e continuam acessíveis na lista paginada.
- **Maiores arquivos.** Busque pelo nome ou por parte do caminho na pasta analisada e em suas subpastas. O ranking usa espaço alocado. O inspetor também mostra o tamanho lógico, útil para entender arquivos esparsos.
- **Cobertura.** A análise informa quando encontrou limites ou itens inacessíveis. O padrão é até 150 mil entradas e 64 níveis. Para aprofundar uma leitura parcial, selecione diretamente a subpasta desejada. Links simbólicos, outros volumes montados abaixo da seleção, pacotes de aplicativos e arquivos sob demanda ficam fora da travessia.
- **APFS.** Links físicos para o mesmo arquivo contam uma vez no total alocado. Clones, snapshots e blocos compartilhados impedem transformar esse total numa previsão exata de espaço recuperável. Mover para a Lixeira mantém os dados no volume.

## O que vale limpar

| O que você encontrou | O que o DiscoLume permite | O que conferir |
| --- | --- | --- |
| Logs de depuração do npm | Selecionar um ou vários para a Lixeira | Apenas nomes gerados pelo npm em `~/.npm/_logs`, sem leitura ou alteração há mais de 30 dias. Guarde os logs de incidentes em investigação. |
| Downloads em cache do Homebrew | Selecionar arquivos compactados para a Lixeira | Apenas nomes com digest em `~/Library/Caches/Homebrew/downloads` e a mesma regra de idade. Um pacote poderá precisar ser baixado novamente. |
| Vídeos, arquivos de instalação, exportações e downloads pessoais | Abrir a origem no Finder ou marcar para exclusão definitiva | Confira se possui outra cópia antes de confirmar. Esses arquivos não entram na limpeza rápida. |
| Dados de desenvolvimento, simuladores e caches de projetos | Localizar pelo mapa ou pela busca | Confira o projeto e a ferramenta que criou os dados. Reconstruir pode custar tempo ou exigir acesso a dependências antigas. |
| Imagens Docker sem tag ou referência | Importar uma captura local e filtrar as imagens sem tag | Contêineres parados, camadas compartilhadas, imagens de banco e origens incertas exigem cuidado. O app não executa remoções no Docker. |
| Volumes Docker, discos virtuais, bancos e backups | Identificar os arquivos grandes visíveis | Podem conter a única cópia dos dados. Nenhum deles é elegível para limpeza rápida. |

Para ir direto a uma das duas pastas de limpeza, use **Escolher pasta**, pressione **⌘⇧G** e cole o caminho. Na aba **Limpeza rápida**, revise os caminhos, marque os itens e confirme. O motor confere novamente a identidade e os metadados antes de mover cada arquivo. Mudanças detectadas suspendem aquele item. O resultado mostra a origem e o destino. Para desfazer, arraste o arquivo da Lixeira para o caminho original indicado. A captura temporária de segurança pode impedir que o comando **Colocar de Volta** do Finder escolha automaticamente a pasta correta.

## Revisar arquivos suspeitos

A aba **Revisão de segurança** lê os arquivos da pasta atual por solicitação. Você pode importar uma lista de indicadores SHA-256 em texto UTF-8, com um digest hexadecimal por linha. Linhas vazias e comentários iniciados por `#` são aceitos. O app calcula os hashes no Mac e aponta correspondências, o arquivo inofensivo de teste EICAR e alguns cabeçalhos de executável incompatíveis com a extensão declarada. A revisão individual também mostra o hash, a permissão de execução e a presença do atributo de quarentena.

A revisão por pasta examina até 10 mil arquivos, com limite de 64 MiB por arquivo e 2 GiB de leitura por revisão. A revisão individual aceita até 1 GiB. O resultado informa os itens pulados e a cobertura parcial. **Uma revisão sem alertas não comprova ausência de malware.** A lista importada é local e depende de sua origem e atualidade. A aplicação não executa, envia ou exclui a amostra.

## Docker offline

Na aba **Docker offline**, abra um inventário JSON previamente exportado. Você pode filtrar as imagens marcadas como *dangling* pelo daemon, conferir os IDs e ver quais estão referenciadas por contêineres, inclusive parados. Metadados de banco e relações de camadas acionam proteções. Identidade ambígua permanece fora das sugestões.

O exportador opcional roda separadamente no Terminal e lê o socket Unix do Docker Desktop ou Colima local. Ele fica fora do bundle instalado. O app só recebe o arquivo JSON. [Gerar e interpretar o inventário](docs/docker.md)

## Como conferir antes de confiar

```sh
swift test
./Scripts/verify.sh "$HOME/Applications/DiscoLume.app"
python3 Scripts/test-network-denial.py "$HOME/Applications/DiscoLume.app"
```

O primeiro comando usa arquivos descartáveis. O segundo verifica a assinatura e a lista exata de permissões. O terceiro compara uma conexão TCP de controle em loopback com um executável de teste assinado com as permissões extraídas do app. Para uso normal, abra o **bundle instalado**. O executável bruto de `swift run` é uma ferramenta de desenvolvimento e não recebe a assinatura de sandbox aplicada no empacotamento. [Verificação de segurança, recuperação e limites](SECURITY.md)

## Inspiração e licença

O [OpenDisk](https://github.com/137137137/OpenDisk) inspirou a navegação visual para investigar espaço em disco. O DiscoLume tem implementação independente, mapa retangular, fluxo conservador de limpeza e revisão local de arquivos. A referência e seus autores mantêm a licença do projeto original.

Código disponível para **uso não comercial** sob a [PolyForm Noncommercial 1.0.0](LICENSE.md).
