import { createWorker } from 'tesseract.js'

export type OcrResult = { text: string; confidence: number }

/** OCR runs in-browser; this helper never uploads the image. */
export async function extractTextFromImage(image: File, onProgress?: (progress: number) => void): Promise<OcrResult> {
  const worker = await createWorker('eng', 1, { logger: message => {
    if (message.status === 'recognizing text') onProgress?.(message.progress)
  } })
  try {
    const result = await worker.recognize(image)
    return { text: result.data.text.trim(), confidence: result.data.confidence }
  } finally {
    await worker.terminate()
  }
}
