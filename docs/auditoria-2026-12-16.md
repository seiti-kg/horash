# Estabilização do horash em 16/12/2026

Base da revisão em `8338c92`. A numeração remete aos 55 itens da auditoria. Alguns itens avaliam o mesmo defeito sob perspectivas diferentes. Este registro descreve a árvore de trabalho antes de publicação.

## Correções e evidências

| Itens | Resultado | Verificação |
|---|---|---|
| 01, 04, 05, 21, 34, 37–40 | O executor do upload tem nome próprio. Acima de 650 MiB a decisão automática ocorre uma vez. Solicitações manuais sobrevivem à validação posterior. | Chromium e HTTP local, com contagem de chamadas ao scanner, VT atrasado, duas vagas e ordem da fila. |
| 02, 03, 08, 35, 36, 44 | O scraper preserva resumo e detalhes da mesma resposta. Conflitos, categorias inválidas e cobertura nula impedem dispensa. A UI sinaliza detecção inclusive só nos detalhes. | Fixtures de JSON parcial, HTML e erros HTTP, além dos testes da interface. |
| 09, 10, 30, 43 | API e scrape compartilham fila. Uma nova tentativa após bloqueio, timeout de consulta e descarte dos pedidos pendentes ao limpar. | Testes de 429, consulta manual durante scrape e limpeza da fila. O processo de scrape já iniciado no servidor pode durar até seu próprio timeout. |
| 06, 07, 13, 41 | Busca por nome de binário, preferência pelos dados externos no executável offline e fallback com a biblioteca Python em subprocesso. | Diretórios simulados e regra benigna real de três bytes. O executável congelado ainda requer YARA nativo. |
| 11, 12, 15, 16, 42 | Reserva do espaço ainda necessário, timeout de inatividade, fechamento do temporário antes da exclusão e espera pelos handlers no encerramento normal. | Testes HTTP de truncamento e timeout verificam liberação. Um encerramento forçado ou bloqueio do Windows ainda pode deixar resíduos. |
| 14, 17, 45 | Python 3.11+, checagem de códigos de saída, diagnóstico final e nomes temporários únicos. | Testes PowerShell isolam funções e simulam falhas do pip e do Chromium. Ainda se deve executar um instalador por destino por vez. |
| 24 | Hash em streaming via Worker, com fallback na página. | Os dois caminhos coincidem com hashlib para 50 MiB. |
| 51, 52, 53, 55 | Contrato HTTP, desenvolvimento, uso, limitações, registro técnico e histórico atualizados. | Documentação local e changelog. |

O teste manual de ponta a ponta usou Chromium, arquivo benigno, resposta simulada de VT indisponível, servidor real, clamscan sem daemon e YARA nativo. Ambos retornaram limpo e o temporário foi removido. Os testes de fronteira usam tamanhos simulados e corpos pequenos. A cobertura de rede é local.

## Trabalho restante em 16/12 e motivos

Esta tabela preserva o diagnóstico da auditoria. O [acompanhamento de 17/12](mapa-melhorias-2026-12-17.md#acompanhamento-após-a-implementação) registra as mudanças posteriores, incluindo a atualização da instalação local, os testes de recuperação, a fila manual e o progresso do lote.

| Itens | Estado | Próxima decisão ou evidência necessária |
|---|---|---|
| 17, 18 | Parcial | Arquivos temporários exclusivos e data local do banco implementados. Um bloqueio de instalação concorrente no mesmo destino e agendamento do freshclam mudam a operação do Windows. Definir política e testar recuperação após falha. |
| 19, 20 | Pendente | Token de sessão altera os clientes HTTP e a CLI. Planejar migração. Assinatura exige identidade e certificado do distribuidor. |
| 22, 23, 27 | Parcial | O progresso atualiza a linha e o painel. Transições ainda recriam a tabela e cada scan mantém seu timer. Consultas simultâneas do mesmo hash compartilham o pedido. Reconsultas após conclusão seguem buscando dados atuais. |
| 25, 29, 32, 33, 46 | Pendente | Comparar CPU, memória, disco, tempo de resposta e isolamento de sessões em lotes representativos antes de ajustar paralelismo, virtualizar a tabela ou reutilizar Chromium. |
| 26, 28, 31 | Pendente | Scan nativo requer garantir que o arquivo selecionado não mudou. Reutilização de vereditos requer política de invalidação por motor e base. Progresso total precisa distinguir bytes processados de espera por VT e engines. |
| 47, 48 | Pendente | GSD instalado, sem planejamento formal local. O handoff traz propostas ainda não aprovadas como milestones. Sincronização global altera os agentes de outros projetos. |
| 49, 50, 54 | Pendente | Validar instalação limpa, atualização e builds antes da release. Definir política de instalação por tag. Publicação, alterações no Notion e atualização da instalação de uso diário ficam fora da revisão local. |

Para repetir as verificações, consulte [desenvolvimento](development.md#testes).
