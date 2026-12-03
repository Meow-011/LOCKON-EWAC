/** The exported PDF, shown in-app. */
import { motion, AnimatePresence } from 'framer-motion';

export function PdfPreviewModal({ previewPdfUrl, onClose }: { previewPdfUrl: string | null; onClose: () => void }) {
  return (
    <AnimatePresence>
      {previewPdfUrl && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          className="fixed inset-0 z-[100] bg-space-900/90 backdrop-blur-sm flex items-center justify-center p-4 md:p-8"
        >
          <div className="bg-space-800 border border-space-500/50 shadow-2xl rounded-lg w-full h-full max-w-6xl flex flex-col overflow-hidden relative">
            <div className="flex items-center justify-between px-4 py-3 border-b border-space-500/30 bg-space-900/50">
              <div className="flex items-center gap-2">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-signal-strong" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"></path><polyline points="14 2 14 8 20 8"></polyline></svg>
                <span className="text-white font-tactical tracking-wider text-sm">PDF REPORT PREVIEW</span>
              </div>
              <button onClick={onClose} className="text-gray-400 hover:text-risk-critical transition-colors bg-space-700/50 hover:bg-risk-critical/20 rounded p-1">
                <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
              </button>
            </div>
            <div className="flex-1 w-full bg-white relative">
              <iframe src={previewPdfUrl} className="w-full h-full border-none" title="PDF Preview" />
            </div>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
