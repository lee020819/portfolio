package com.example.glassassist

import android.content.Context
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.util.Log
import org.pytorch.IValue
import org.pytorch.LiteModuleLoader
import org.pytorch.Module
import org.pytorch.Tensor
import java.io.File
import java.io.FileOutputStream

// TC-ResNet 기반 온디바이스 웨이크워드("코비야") 상시 검출기.
// 안경/폰 마이크를 상시 캡처해 0.5초마다 최근 2초 구간을 모델에 넣어 판정한다.
// 모델(assets/tcresnet_wakeword.ptl)은 mel-spectrogram 변환까지 포함되어 있어
// 여기서는 원본 PCM 파형만 넘기면 된다 (학습 파이프라인과 동일하게 재현된 것을 검증 완료).
class TcResNetWakeWordDetector(private val context: Context) {

    companion object {
        private const val TAG = "TcResNetWW"
        private const val SAMPLE_RATE = 16000
        private const val WINDOW_SAMPLES = SAMPLE_RATE * 2   // 2.0초 (모델 입력 길이 고정)
        private const val STEP_SAMPLES = SAMPLE_RATE / 2     // 0.5초마다 슬라이딩 추론
        private const val THRESHOLD = 0.992f                 // config.py BEST_THRESHOLD와 동일
        private const val MODEL_ASSET = "tcresnet_wakeword.ptl"
    }

    interface Listener {
        fun onWakeWordDetected(probability: Float)
    }

    @Volatile private var running = false
    private var thread: Thread? = null
    private var module: Module? = null
    private var listener: Listener? = null

    fun setListener(l: Listener?) {
        listener = l
    }

    val isRunning: Boolean
        get() = running

    private fun assetFilePath(assetName: String): String {
        val outFile = File(context.filesDir, assetName)
        if (!outFile.exists() || outFile.length() == 0L) {
            context.assets.open(assetName).use { input ->
                FileOutputStream(outFile).use { output -> input.copyTo(output) }
            }
        }
        return outFile.absolutePath
    }

    fun start() {
        if (running) return
        running = true
        thread = Thread {
            try {
                module = LiteModuleLoader.load(assetFilePath(MODEL_ASSET))
            } catch (e: Exception) {
                Log.e(TAG, "TC-ResNet 모델 로드 실패: ${e.message}", e)
                running = false
                return@Thread
            }
            captureLoop()
        }.also { it.start() }
    }

    fun stop() {
        running = false
        // 캡처 스레드 자기 자신에서 호출된 경우(예: 검출 콜백 내부) join()하면 데드락이므로 건너뜀
        if (Thread.currentThread() != thread) {
            thread?.join(1000)
        }
        thread = null
        module = null
    }

    @Suppress("MissingPermission")
    private fun captureLoop() {
        val minBuf = AudioRecord.getMinBufferSize(
            SAMPLE_RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT
        )
        val bufSize = maxOf(minBuf, STEP_SAMPLES * 2)
        val recorder = AudioRecord(
            MediaRecorder.AudioSource.MIC, SAMPLE_RATE,
            AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, bufSize
        )

        // 2초짜리 링버퍼: 매 스텝(0.5초)마다 오래된 구간을 밀어내고 새 오디오를 채운다
        val ring = ShortArray(WINDOW_SAMPLES)
        var filled = 0
        val stepBuf = ShortArray(STEP_SAMPLES)

        try {
            recorder.startRecording()
            while (running) {
                var read = 0
                while (read < STEP_SAMPLES && running) {
                    val n = recorder.read(stepBuf, read, STEP_SAMPLES - read)
                    if (n > 0) read += n
                }
                if (!running) break

                System.arraycopy(ring, STEP_SAMPLES, ring, 0, WINDOW_SAMPLES - STEP_SAMPLES)
                System.arraycopy(stepBuf, 0, ring, WINDOW_SAMPLES - STEP_SAMPLES, STEP_SAMPLES)
                filled = minOf(filled + STEP_SAMPLES, WINDOW_SAMPLES)
                if (filled < WINDOW_SAMPLES) continue // 아직 2초 분량이 안 채워짐

                val prob = try {
                    runInference(ring)
                } catch (e: Exception) {
                    Log.e(TAG, "추론 오류: ${e.message}", e)
                    continue
                }

                if (prob >= THRESHOLD) {
                    Log.d(TAG, "웨이크워드 검출 (prob=$prob)")
                    running = false // 검출 즉시 자기 자신을 정지 (재개는 호출측이 다시 start())
                    listener?.onWakeWordDetected(prob)
                    break
                }
            }
        } finally {
            recorder.stop()
            recorder.release()
        }
    }

    // pcm(16bit) -> float32 (-1..1, 학습 시 soundfile.read(dtype="float32")와 동일한 정규화) -> 모델 추론
    private fun runInference(pcm: ShortArray): Float {
        val floatArray = FloatArray(pcm.size) { pcm[it] / 32768f }
        val inputTensor = Tensor.fromBlob(floatArray, longArrayOf(1, pcm.size.toLong()))
        val output = module!!.forward(IValue.from(inputTensor)).toTensor()
        val probs = output.dataAsFloatArray // [not-wakeword 확률, wakeword 확률]
        return probs[1]
    }
}
