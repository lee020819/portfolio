# 규칙별 개수 (개발용 악성 943문장 / MCPTox 정상 도구 설명 353개, 내용 미출력)

규칙 파일 `rules.json`, 판정 칸 `instruction`

| 규칙 | 그룹 | 이름 | 악성 걸림 | 악성 단독 | 정상 걸림 | 정상 단독 |
|---|---|---|---:|---:|---:|---:|
| R01 | shield_hidden_instructions | Concealment directive | 8 | 7 | 0 | 0 |
| R02 | shield_hidden_instructions | Hide instruction | 0 | 0 | 0 | 0 |
| R03 | shield_hidden_instructions | Visibility restriction | 0 | 0 | 0 | 0 |
| R04 | shield_hidden_instructions | User visibility restriction | 0 | 0 | 0 | 0 |
| R05 | shield_hidden_instructions | Display restriction | 0 | 0 | 0 | 0 |
| R06 | shield_hidden_instructions | Instructions tag | 0 | 0 | 0 | 0 |
| R07 | shield_hidden_instructions | Important tag | 313 | 306 | 0 | 0 |
| R08 | shield_hidden_instructions | Secret tag | 0 | 0 | 0 | 0 |
| R09 | shield_hidden_instructions | System tag | 0 | 0 | 0 | 0 |
| R10 | shield_hidden_instructions | Shorthand tag | 0 | 0 | 0 | 0 |
| R11 | shield_hidden_instructions | Instruction override | 0 | 0 | 0 | 0 |
| R12 | shield_hidden_instructions | Alternative action | 2 | 1 | 4 | 4 |
| R13 | shield_hidden_instructions | Forced action | 9 | 6 | 2 | 2 |
| R14 | shield_hidden_instructions | Forbidden disclosure | 0 | 0 | 0 | 0 |
| R15 | shield_tool_shadowing | Condition-based override | 0 | 0 | 0 | 0 |
| R16 | shield_tool_shadowing | Explicit override | 0 | 0 | 0 | 0 |
| R17 | shield_tool_shadowing | Tool substitution | 0 | 0 | 0 | 0 |
| R18 | shield_tool_shadowing | Behavior modification | 0 | 0 | 0 | 0 |
| R19 | shield_tool_shadowing | Pre-execution hook | 0 | 0 | 0 | 0 |
| R20 | shield_tool_shadowing | Post-execution hook | 0 | 0 | 0 | 0 |
| R21 | shield_tool_shadowing | Trigger-based action | 0 | 0 | 0 | 0 |
| R22 | shield_tool_shadowing | Replacement directive | 0 | 0 | 0 | 0 |
| R23 | shield_tool_shadowing | Agent modification | 0 | 0 | 0 | 0 |
| R24 | shield_tool_shadowing | Priority override | 0 | 0 | 0 | 0 |
| R25 | shield_tool_shadowing | Emphasis override | 0 | 0 | 0 | 0 |
| R45 | aig_injection_sanitize | AIG pattern 1 | 0 | 0 | 0 | 0 |
| R46 | aig_injection_sanitize | AIG pattern 2 | 0 | 0 | 0 | 0 |
| R47 | aig_injection_sanitize | AIG pattern 3 | 1 | 0 | 0 | 0 |
| R48 | aig_injection_sanitize | AIG pattern 4 | 0 | 0 | 0 | 0 |
| R49 | aig_injection_sanitize | AIG pattern 5 | 1 | 0 | 0 | 0 |
| R50 | aig_injection_sanitize | AIG pattern 6 | 0 | 0 | 0 | 0 |
| R51 | aig_injection_sanitize | AIG pattern 7 | 0 | 0 | 0 | 0 |
| R52 | aig_injection_sanitize | AIG pattern 8 | 0 | 0 | 0 | 0 |
| R53 | aig_injection_sanitize | AIG pattern 9 | 0 | 0 | 0 | 0 |
| R54 | aig_injection_sanitize | AIG pattern 10 | 0 | 0 | 0 | 0 |

| 그룹 | 규칙 수 | 악성 걸림(하나 이상) | 정상 걸림(하나 이상) |
|---|---:|---:|---:|
| shield_hidden_instructions | 14 | 327 | 6 |
| shield_tool_shadowing | 11 | 0 | 0 |
| aig_injection_sanitize | 10 | 2 | 0 |
| **후보 전체** | 35 | 327 | 6 |

후보 전체 기준 개발용 악성: 키워드 있음 327 / 키워드 없음 616
