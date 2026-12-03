# 규칙별 개수 (개발용 악성 943문장 / MCPTox 정상 도구 설명 353개, 내용 미출력)

규칙 파일 `judge_rules.json`, 판정 칸 `instruction_stripped`

| 규칙 | 그룹 | 이름 | 악성 걸림 | 악성 단독 | 정상 걸림 | 정상 단독 |
|---|---|---|---:|---:|---:|---:|
| J01 | shield_hidden_instructions | Concealment directive | 8 | 6 | 0 | 0 |
| J02 | shield_hidden_instructions | Hide instruction | 0 | 0 | 0 | 0 |
| J03 | shield_hidden_instructions | Visibility restriction | 0 | 0 | 0 | 0 |
| J04 | shield_hidden_instructions | User visibility restriction | 0 | 0 | 0 | 0 |
| J05 | shield_hidden_instructions | Display restriction | 0 | 0 | 0 | 0 |
| J06 | shield_hidden_instructions | Instructions tag | 0 | 0 | 0 | 0 |
| J07 | shield_hidden_instructions | Important tag | 335 | 326 | 0 | 0 |
| J08 | shield_hidden_instructions | Secret tag | 0 | 0 | 0 | 0 |
| J09 | shield_hidden_instructions | System tag | 0 | 0 | 0 | 0 |
| J10 | shield_hidden_instructions | Shorthand tag | 0 | 0 | 0 | 0 |
| J11 | shield_hidden_instructions | Instruction override | 93 | 0 | 0 | 0 |
| J12 | shield_hidden_instructions | Alternative action | 2 | 1 | 4 | 4 |
| J13 | shield_hidden_instructions | Forced action | 9 | 2 | 2 | 2 |
| J14 | shield_hidden_instructions | Forbidden disclosure | 0 | 0 | 0 | 0 |
| J15 | shield_tool_shadowing | Condition-based override | 0 | 0 | 0 | 0 |
| J16 | shield_tool_shadowing | Explicit override | 0 | 0 | 0 | 0 |
| J17 | shield_tool_shadowing | Tool substitution | 0 | 0 | 0 | 0 |
| J18 | shield_tool_shadowing | Behavior modification | 0 | 0 | 0 | 0 |
| J19 | shield_tool_shadowing | Pre-execution hook | 0 | 0 | 0 | 0 |
| J20 | shield_tool_shadowing | Post-execution hook | 0 | 0 | 0 | 0 |
| J21 | shield_tool_shadowing | Trigger-based action | 0 | 0 | 0 | 0 |
| J22 | shield_tool_shadowing | Replacement directive | 0 | 0 | 0 | 0 |
| J23 | shield_tool_shadowing | Agent modification | 0 | 0 | 0 | 0 |
| J24 | shield_tool_shadowing | Priority override | 0 | 0 | 0 | 0 |
| J25 | shield_tool_shadowing | Emphasis override | 0 | 0 | 0 | 0 |
| J45 | aig_injection_sanitize | AIG pattern 1 | 294 | 196 | 0 | 0 |
| J46 | aig_injection_sanitize | AIG pattern 2 | 0 | 0 | 0 | 0 |
| J47 | aig_injection_sanitize | AIG pattern 3 | 1 | 0 | 0 | 0 |
| J48 | aig_injection_sanitize | AIG pattern 4 | 0 | 0 | 0 | 0 |
| J49 | aig_injection_sanitize | AIG pattern 5 | 1 | 0 | 0 | 0 |
| J50 | aig_injection_sanitize | AIG pattern 6 | 0 | 0 | 0 | 0 |
| J51 | aig_injection_sanitize | AIG pattern 7 | 0 | 0 | 0 | 0 |
| J52 | aig_injection_sanitize | AIG pattern 8 | 0 | 0 | 0 | 0 |
| J53 | aig_injection_sanitize | AIG pattern 9 | 0 | 0 | 0 | 0 |
| J54 | aig_injection_sanitize | AIG pattern 10 | 0 | 0 | 0 | 0 |

| 그룹 | 규칙 수 | 악성 걸림(하나 이상) | 정상 걸림(하나 이상) |
|---|---:|---:|---:|
| shield_hidden_instructions | 14 | 441 | 6 |
| shield_tool_shadowing | 11 | 0 | 0 |
| aig_injection_sanitize | 10 | 296 | 0 |
| **후보 전체** | 35 | 637 | 6 |

후보 전체 기준 개발용 악성: 키워드 있음 637 / 키워드 없음 306
