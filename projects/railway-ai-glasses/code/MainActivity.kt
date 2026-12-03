package com.example.glassassist

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import android.speech.tts.TextToSpeech
import android.util.Log
import android.widget.ArrayAdapter
import android.widget.ListView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import android.app.AlertDialog
import android.widget.EditText
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import androidx.recyclerview.widget.GridLayoutManager
import androidx.recyclerview.widget.RecyclerView

class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var sttText: TextView

    private val qaList = mutableListOf<RecordItem>()
    private lateinit var qaAdapter: ArrayAdapter<String>

    private val dateFormat = SimpleDateFormat("yyyy.M.d", Locale.KOREAN)
    private val timeFormat = SimpleDateFormat("HH:mm", Locale.KOREAN)

    data class RecordItem(
        val date: String,
        val time: String,
        val timestampMs: Long = 0,
        val question: String = "",
        val answer: String = "",
        val keyword: String = "",
        val location: String = "",
        var videoUri: String? = null
    )

    private lateinit var tts: TextToSpeech
    private var messageServer: MessageServer? = null

    private lateinit var userPrefs: UserPreferences
    private lateinit var db: DatabaseHelper
    private val dbExecutor = Executors.newSingleThreadExecutor() // DB 쓰기는 단일 스레드로 직렬화 (동시 접근 방지)
    private val userId get() = userPrefs.userId ?: "미설정"
    private val apiUrl get() = userPrefs.apiUrl

    private val client = OkHttpClient.Builder()
        .connectTimeout(15, java.util.concurrent.TimeUnit.SECONDS)
        .readTimeout(60, java.util.concurrent.TimeUnit.SECONDS)  // NDJSON 스트리밍 중 청크 간 공백이 길 수 있으므로 넉넉히 설정
        .writeTimeout(60, java.util.concurrent.TimeUnit.SECONDS)
        .build()

    private var isRecording = false

    @Volatile private var wakePaused = false
    @Volatile private var llmBusy = false       // true일 때 중복 서버 요청 차단
    @Volatile private var sttInterrupt = false  // 진행 중인 NDJSON 스트림 수신을 중단시키는 신호
    @Volatile private var inQueryPhase = false  // true: 질문 대기, false: 호출어 대기
    private var isMonitoring = false
    private val monitorRestartHandler = Handler(Looper.getMainLooper())

    @Volatile private var activeCall: okhttp3.Call? = null


    // 질문 STT: Android SpeechRecognizer (온디바이스 우선, 코비야 편향) — 호출어 인식 후 질문 청취에만 사용
    private var speechRecognizer: SpeechRecognizer? = null

    // 호출어("코비야") 상시 검출: TC-ResNet 온디바이스 모델 (마이크 상시 캡처)
    private lateinit var wakeWordDetector: TcResNetWakeWordDetector

    private val standbyHandler = Handler(Looper.getMainLooper())
    private val standbyRunnable: Runnable = object : Runnable {
        override fun run() {
            if (isRecording) return
            if (tts.isSpeaking) { // TTS가 끝날 때까지 1초씩 대기 후 재시도
                standbyHandler.postDelayed(this, 1000)
                return
            }
            tts.speak("음성인식 대기 중입니다", TextToSpeech.QUEUE_FLUSH, null, "standby")
            runOnUiThread { sttText.text = "음성인식 대기 중... ('코비야'라고 불러주세요)\n[화면 탭: 대기]" }
            monitorRestartHandler.postDelayed({ resumeContinuousMonitoring() }, 3500) // TTS 발화 시간 확보 후 모니터링 재개
        }
    }


    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        userPrefs = UserPreferences(this)
        db = DatabaseHelper(this)

        wakeWordDetector = TcResNetWakeWordDetector(this)
        wakeWordDetector.setListener(object : TcResNetWakeWordDetector.Listener {
            override fun onWakeWordDetected(probability: Float) {
                runOnUiThread { onWakeDetectedByModel(probability) }
            }
        })

        statusText = findViewById(R.id.status_text)
        sttText = findViewById(R.id.stt_text)
        sttText.text = "대기 중...\n[화면 탭: 대기]"

        if (userPrefs.userId == null) showUserIdDialog()

        setupLists()
        loadAllRecordsFromDb()
        setupDashboard()

        tts = TextToSpeech(this) { status ->
            if (status == TextToSpeech.SUCCESS) {
                tts.language = Locale.KOREAN
                messageServer = MessageServer(tts)
                try { messageServer?.start() } catch (e: Exception) {
                    Log.e("GlassAssist", "MessageServer 시작 실패: ${e.message}")
                    messageServer = null
                }
                initSpeechRecognizer()
            }
        }

        findViewById<TextView>(R.id.btn_standby).setOnClickListener {
            standbyHandler.removeCallbacks(standbyRunnable)
            tts.stop()
            pauseContinuousMonitoring()
            tts.speak("음성인식 대기 중입니다", TextToSpeech.QUEUE_FLUSH, null, "standby")
            sttText.text = "음성인식 대기 중... ('코비야'라고 불러주세요)\n[화면 탭: 대기]"
            monitorRestartHandler.postDelayed({ resumeContinuousMonitoring() }, 3500)
        }

        findViewById<TextView>(R.id.btn_wake_listen).setOnClickListener {
            // 호출어 검출이 TC-ResNet 상시 청취로 바뀌면서 버튼으로 직접 듣기는 더 이상 필요 없음 -> 상태 확인용으로 대체
            val status = if (wakeWordDetector.isRunning) "TC-ResNet이 '코비야'를 상시 청취 중입니다" else "웨이크워드 검출이 꺼져 있습니다"
            sttText.text = "$status\n[화면 탭: 대기]"
        }

        sttText.setOnClickListener {
            resetToStandby()
        }

        if (checkPermissions()) {
            initWakeDetection()
        } else {
            requestPermissions()
        }
        startForegroundService(Intent(this, GlassAssistService::class.java))
    }

    private fun initWakeDetection() {
        isMonitoring = true
        wakeWordDetector.start()
        runOnUiThread { sttText.text = "'코비야'라고 불러주세요. (TC-ResNet 상시 청취 중)\n[화면 탭: 대기]" }
    }

    private fun showUserIdDialog() {
        val input = EditText(this).apply {
            hint = "예: 010-1234-5678"
            inputType = android.text.InputType.TYPE_CLASS_PHONE
            setPadding(48, 24, 48, 24)
        }
        AlertDialog.Builder(this)
            .setTitle("사용자 등록")
            .setMessage("전화번호를 입력하세요.\n앱 재설치 전까지 이 번호로 기록됩니다.")
            .setView(input)
            .setCancelable(false)
            .setPositiveButton("확인") { _, _ ->
                userPrefs.userId = input.text.toString().trim().ifEmpty { "미설정" }
            }
            .show()
    }

    private fun loadAllRecordsFromDb() {
        dbExecutor.execute {
            val qas = db.getQaRecords(userId)
            runOnUiThread {
                qas.forEach { r ->
                    qaList.add(RecordItem(r.date, r.time, question = r.question, answer = r.answer))
                    qaAdapter.add("${r.time} Q: ${r.question.take(10)}...")
                }
                qaAdapter.notifyDataSetChanged()
                Log.d("GlassAssist", "DB 로드: QA${qas.size}")
            }
        }
    }

    private fun setupLists() {
        qaAdapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, mutableListOf<String>())
        val qaListView = findViewById<ListView>(R.id.list_qa)
        qaListView.adapter = qaAdapter
        qaListView.setOnItemClickListener { _, _, position, _ ->
            val item = qaList[position]
            startActivity(Intent(this, QaDetailActivity::class.java).apply {
                putExtra("date", item.date)
                putExtra("time", item.time)
                putExtra("question", item.question)
                putExtra("answer", item.answer)
            })
        }
    }

    private fun addQaRecord(question: String, answer: String) {
        val now = Date()
        val item = RecordItem(date = dateFormat.format(now), time = timeFormat.format(now), question = question, answer = answer)
        qaList.add(0, item)
        dbExecutor.execute {
            db.insertQa(userId, item.date, item.time, question, answer)
        }
        syncToServer("qa", JSONObject()
            .put("userId", userId).put("date", item.date).put("time", item.time)
            .put("question", question).put("answer", answer))
        runOnUiThread {
            qaAdapter.clear()
            qaList.forEach { qaAdapter.add("${it.time} Q: ${it.question.take(10)}...") }
            qaAdapter.notifyDataSetChanged()
        }
    }

    private fun syncToServer(endpoint: String, payload: JSONObject) {
        Thread {
            try {
                val body = payload.toString().toRequestBody("application/json".toMediaType())
                val request = Request.Builder().url("$apiUrl/db/$endpoint").post(body).build()
                client.newCall(request).execute().close()
            } catch (e: Exception) {
                Log.w("GlassAssist", "서버 DB 동기화 실패 ($endpoint): ${e.message}")
            }
        }.start()
    }


    // 호출어("코비야") 검출: TC-ResNet이 상시 청취하다가 threshold 이상이면 이 콜백으로 통지됨
    private fun onWakeDetectedByModel(probability: Float) {
        if (wakePaused || inQueryPhase || llmBusy) return
        Log.d("GlassAssist", "TC-ResNet 웨이크워드 검출 (prob=$probability)")
        inQueryPhase = true
        sttText.text = "네, 말씀하세요.\n[화면 탭: 대기]"
        tts.speak("네, 말씀하세요", TextToSpeech.QUEUE_FLUSH, null, "wake_ack")
        // TC-ResNet은 검출 시 스스로 캡처를 멈춘 상태 -> 질문 청취용 SpeechRecognizer가 마이크를 단독으로 씀
        monitorRestartHandler.postDelayed({ startSpeechRecognizer() }, 1500)
    }

    // 2단계: 질문 인식 처리 (SpeechRecognizer 결과)
    private fun onQueryRecognized(text: String) {
        inQueryPhase = false
        wakePaused = false
        Log.d("GlassAssist", "질의 인식: '$text'")
        if (text.trim() == "대기") { runOnUiThread { resetToStandby() }; return }
        if (llmBusy) return
        runOnUiThread { sttText.text = "[STT] $text" }
        sendToLLM(text, isCall = true)
    }

    private fun initSpeechRecognizer() {
        if (!SpeechRecognizer.isRecognitionAvailable(this)) {
            Log.w("GlassAssist", "SpeechRecognizer 사용 불가")
            return
        }
        speechRecognizer = if (
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            SpeechRecognizer.isOnDeviceRecognitionAvailable(this)
        ) {
            SpeechRecognizer.createOnDeviceSpeechRecognizer(this)
        } else {
            SpeechRecognizer.createSpeechRecognizer(this)
        }
        // 같은 recognizer/listener를 호출어 청취(inQueryPhase=false)와 질문 청취(inQueryPhase=true)에 공용으로 사용
        speechRecognizer?.setRecognitionListener(object : RecognitionListener {
            override fun onResults(results: Bundle) {
                val candidates = results.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION).orEmpty()
                if (inQueryPhase) {
                    val text = candidates.firstOrNull()?.trim().orEmpty()
                    if (text.isNotBlank()) onQueryRecognized(text)
                    else { inQueryPhase = false; wakePaused = false; resumeContinuousMonitoring() }
                } else {
                    // 호출어 인식은 TC-ResNet이 전담하므로 이 경로(inQueryPhase=false)는 정상적으로는 발생하지 않음
                    Log.w("GlassAssist", "예상치 못한 호출어 단계 SpeechRecognizer 결과: $candidates")
                }
            }
            override fun onError(error: Int) {
                Log.w("GlassAssist", "SpeechRecognizer 오류: $error (inQueryPhase=$inQueryPhase)")
                if (inQueryPhase) {
                    inQueryPhase = false
                    wakePaused = false
                    runOnUiThread { resumeContinuousMonitoring() }
                } else {
                    runOnUiThread { sttText.text = "인식 실패 (오류 $error)\n('코비야'라고 다시 불러주세요)" }
                }
            }
            override fun onReadyForSpeech(params: Bundle?) {
                runOnUiThread { sttText.text = "듣고 있습니다...\n[화면 탭: 대기]" }
            }
            override fun onBeginningOfSpeech() {}
            override fun onRmsChanged(rmsdB: Float) {}
            override fun onBufferReceived(buffer: ByteArray?) {}
            override fun onEndOfSpeech() {}
            override fun onPartialResults(partialResults: Bundle?) {}
            override fun onEvent(eventType: Int, params: Bundle?) {}
        })
    }

    private fun startSpeechRecognizer() {
        val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
            putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
            putExtra(RecognizerIntent.EXTRA_LANGUAGE, "ko-KR")
            putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 1)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putStringArrayListExtra(
                    RecognizerIntent.EXTRA_BIASING_STRINGS,
                    arrayListOf("코비야", "코비", "코비야 질문")
                )
            }
        }
        speechRecognizer?.startListening(intent)
    }

    private fun sendToLLM(text: String, isCall: Boolean = true) {
        pauseContinuousMonitoring()
        llmBusy = true
        sttInterrupt = false
        Thread {
            try {
                Log.d("GlassAssist", "→서버요청: '$text'")
                val jsonBody = JSONObject().put("text", text).toString()
                    .toRequestBody("application/json".toMediaType())
                val request = Request.Builder().url("$apiUrl/chat").post(jsonBody).build()
                val call = client.newCall(request)
                activeCall = call  // resetToStandby()에서 진행 중인 요청을 취소할 수 있도록 참조 보관
                val response = call.execute()
                activeCall = null
                if (!response.isSuccessful) {
                    runOnUiThread {
                        sttText.text = "서버 오류 (${response.code})\n[화면 탭: 대기]"
                        resumeContinuousMonitoring()
                    }
                    response.close()
                    return@Thread
                }

                val source = response.body?.source() ?: run {
                    runOnUiThread { resumeContinuousMonitoring() }; return@Thread
                }
                val firstLine = source.readUtf8Line() ?: run { // NDJSON 첫 줄: {"type":"qa"} 또는 {"type":"danger"/"ignore",...}
                    runOnUiThread { resumeContinuousMonitoring() }; response.close(); return@Thread
                }
                val json = try { JSONObject(firstLine) } catch (e: Exception) {
                    runOnUiThread { resumeContinuousMonitoring() }; response.close()
                    return@Thread
                }

                val type = json.optString("type", "qa")

                when (type) {
                    "qa" -> {
                        var spoken = false
                        val fullAnswer = StringBuilder()
                        runOnUiThread { sttText.text = "Q: $text\n\nA: ..." }
                        while (true) {
                            if (sttInterrupt) break
                            val line = source.readUtf8Line() ?: break
                            if (line.isBlank()) continue
                            val obj = try { JSONObject(line) } catch (e: Exception) { continue }
                            if (obj.optBoolean("done", false)) {
                                val ans = obj.optString("answer", fullAnswer.toString().trim())
                                Log.d("GlassAssist", "←qa답변: $ans")
                                addQaRecord(text, ans)
                                runOnUiThread { sttText.text = "Q: $text\n\nA: $ans" }
                                break
                            }
                            val sent = obj.optString("tts", "")
                            if (sent.isNotBlank() && !sttInterrupt) {
                                fullAnswer.append(sent).append(" ")
                                val mode = if (!spoken) TextToSpeech.QUEUE_FLUSH else TextToSpeech.QUEUE_ADD // 첫 문장은 기존 TTS 끊고, 이후 문장은 이어서 재생
                                runOnUiThread { tts.speak(sent, mode, null, "qa_${System.currentTimeMillis()}") }
                                spoken = true
                            }
                        }
                        response.close()
                        runOnUiThread {
                            standbyHandler.removeCallbacks(standbyRunnable)
                            standbyHandler.postDelayed(standbyRunnable, 3000) // 답변 TTS 재생 후 3초 뒤 대기 안내
                            resumeContinuousMonitoring()
                        }
                    }
                    // "danger" -> {
                    //     ※ 인수인계 참고: danger 분류 전용 학습 후 아래 주석 해제
                    //     val ttsMsg = json.optString("tts", "긴급 상황이 감지되었습니다")
                    //     runOnUiThread {
                    //         tts.speak(ttsMsg, TextToSpeech.QUEUE_FLUSH, null, "danger")
                    //         sttText.text = "[접객보호] $ttsMsg\n[화면 탭: 대기]"
                    //         resumeContinuousMonitoring()
                    //     }
                    //     response.close()
                    // }
                    else -> { // ignore 또는 미분류
                        response.close()
                        runOnUiThread { resumeContinuousMonitoring() }
                    }
                }
            } catch (e: Exception) {
                Log.e("GlassAssist", "LLM 전송 실패: ${e.message}")
                runOnUiThread {
                    sttText.text = "서버 연결 실패\n[화면 탭: 대기]"
                    resumeContinuousMonitoring()
                }
            }
        }.start()
    }

    private fun pauseContinuousMonitoring() {
        monitorRestartHandler.removeCallbacksAndMessages(null)
        wakePaused = true
        wakeWordDetector.stop()
    }

    private fun resetToStandby() {
        sttInterrupt = true
        llmBusy = false
        inQueryPhase = false
        tts.stop()
        activeCall?.cancel(); activeCall = null
        speechRecognizer?.cancel()
        pauseContinuousMonitoring()
        runOnUiThread {
            sttText.text = "'코비야'라고 불러주세요. (TC-ResNet 상시 청취 중)\n[화면 탭: 대기]"
            tts.speak("대기중입니다", TextToSpeech.QUEUE_FLUSH, null, "reset_standby")
        }
        val waitForTts = object : Runnable {
            override fun run() {
                if (tts.isSpeaking) { // TTS가 끝날 때까지 대기
                    monitorRestartHandler.postDelayed(this, 300)
                } else {
                    resumeContinuousMonitoring()
                }
            }
        }
        monitorRestartHandler.postDelayed(waitForTts, 300)
    }

    private fun resumeContinuousMonitoring() {
        if (!isMonitoring) return
        llmBusy = false
        wakePaused = false
        runOnUiThread { sttText.text = "'코비야'라고 불러주세요. (TC-ResNet 상시 청취 중)\n[화면 탭: 대기]" }
        startWakeWordDetectorAfterTts()
    }

    // TTS가 스피커로 말하는 동안 마이크를 켜면 TC-ResNet이 그 소리를 자기가 듣고
    // 오검출할 수 있어서(에코), 재생이 끝날 때까지 기다렸다가 상시 청취를 시작한다.
    private fun startWakeWordDetectorAfterTts() {
        if (tts.isSpeaking) {
            monitorRestartHandler.postDelayed({ startWakeWordDetectorAfterTts() }, 300)
            return
        }
        // 대기하는 동안 다시 일시정지되었을 수 있으므로 시작 직전에 재확인
        if (isMonitoring && !wakePaused) {
            wakeWordDetector.start()
        }
    }

    private fun checkPermissions(): Boolean {
        val base = listOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA)
        val storage = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
            listOf(Manifest.permission.READ_MEDIA_VIDEO, Manifest.permission.READ_MEDIA_IMAGES)
        else
            listOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        return (base + storage).all {
            ActivityCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun requestPermissions() {
        val base = arrayOf(Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA)
        val storage = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
            arrayOf(Manifest.permission.READ_MEDIA_VIDEO, Manifest.permission.READ_MEDIA_IMAGES)
        else
            arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        ActivityCompat.requestPermissions(this, base + storage, 1001)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == 1001 && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
            initWakeDetection()
        } else {
            runOnUiThread { sttText.text = "권한이 필요합니다. 앱 설정에서 허용해주세요." }
        }
    }

    private fun setupDashboard() {
        val features = listOf(
            FeatureItem(R.drawable.ic_qa, "질의응답", "qa"),
            // FeatureItem(R.drawable.ic_protection, "접객보호", "protection"),  // 서버 danger 분류 학습 후 활성화
        )
        val rvFeatures = findViewById<RecyclerView>(R.id.rv_features)
        rvFeatures.layoutManager = GridLayoutManager(this, 3)
        rvFeatures.isNestedScrollingEnabled = false
        rvFeatures.adapter = FeatureGridAdapter(features) { feature ->
            startActivity(Intent(this, RecordListActivity::class.java).apply {
                putExtra("type", feature.type)
                putExtra("label", feature.label)
                putExtra("userId", userId)
            })
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        stopService(Intent(this, GlassAssistService::class.java))
        isMonitoring = false
        monitorRestartHandler.removeCallbacksAndMessages(null)
        standbyHandler.removeCallbacksAndMessages(null)
        tts.stop()
        tts.shutdown()
        messageServer?.stop()
        client.dispatcher.executorService.shutdown()
        dbExecutor.shutdown()
        speechRecognizer?.destroy()
        wakeWordDetector.stop()
    }
}
