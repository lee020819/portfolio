# 핵심 코드 일부 (Android 앱)

원본 저장소에는 코레일이 제공한 대외비 자료로 만든 데이터가 포함되어 공개하지 않습니다. 여기에는 문제 해결과 관련된 앱 코드 두 파일만 옮겼습니다. 학습·검색 데이터, 모델 파일, 서버 주소, SDK 토큰, 서버 코드는 포함하지 않습니다.

| 파일 | 내용 |
|---|---|
| `MainActivity.kt` | 호출어 감지 → 질문 청취 → `/chat` 요청 → NDJSON 스트림 수신·문장별 재생 → 감지 재개 |
| `TcResNetWakeWordDetector.kt` | TC-ResNet 온디바이스 호출어 감지 (2초 창, 0.5초 간격, 임계값 0.992) |

## 읽을 곳

- **문장 단위 스트림 수신** · `MainActivity.kt`의 `sendToLLM()`: 첫 줄 `{"type"}`으로 분기하고, 이후 `{"tts"}` 줄을 받는 즉시 TTS에 넣습니다(첫 문장 `QUEUE_FLUSH`, 이후 `QUEUE_ADD`). `{"done"}`을 받으면 기록을 저장합니다.
- **연결 시간 제한** · `OkHttpClient.Builder()`: 연결 15초, 읽기·쓰기 60초.
- **자기 안내 음성 재호출 방지** · `pauseContinuousMonitoring()`, `startWakeWordDetectorAfterTts()`: 요청 중에는 감지를 멈추고, TTS가 끝났는지 0.3초 간격으로 확인한 뒤에만 다시 켭니다. 상태 플래그 `wakePaused`, `inQueryPhase`, `llmBusy`로 중복 진입을 막습니다.
- **호출 직후 마이크 넘기기** · `onWakeDetectedByModel()`: 감지 뒤 1.5초 후 SpeechRecognizer가 마이크를 단독으로 씁니다.
- **요청 취소** · `resetToStandby()`: 화면 탭으로 진행 중인 요청과 스트림 수신을 중단합니다.
