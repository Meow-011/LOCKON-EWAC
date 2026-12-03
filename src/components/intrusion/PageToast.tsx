/** The LAN audit page's own notice, bottom right, gone after three seconds. */
import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

type ToastType = 'success' | 'error' | 'info';

export function usePageToast() {
  const [toast, setToast] = useState<{ show: boolean; message: string; type: ToastType }>({ show: false, message: '', type: 'info' });
  const showToast = (message: string, type: ToastType = 'success') => {
    setToast({ show: true, message, type });
    setTimeout(() => setToast(prev => ({ ...prev, show: false })), 3000);
  };
  return { toast, showToast };
}

export function PageToast({ toast }: { toast: { show: boolean; message: string; type: ToastType } }) {
  return (
    <AnimatePresence>
      {toast.show && (
        <motion.div
          initial={{ opacity: 0, y: 50 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: 50 }}
          className={`fixed bottom-6 right-6 z-[200] px-5 py-3 rounded-lg border backdrop-blur-md shadow-2xl text-xs font-tactical tracking-wider flex items-center gap-2 ${
            toast.type === 'success' ? 'bg-signal-strong/20 border-signal-strong/40 text-signal-strong' :
            toast.type === 'error' ? 'bg-risk-critical/20 border-risk-critical/40 text-risk-critical' :
            'bg-neon-500/20 border-neon-500/40 text-neon-400'
          }`}
        >
          {toast.type === 'success' ? '✓' : toast.type === 'error' ? '✗' : 'ℹ'} {toast.message}
        </motion.div>
      )}
    </AnimatePresence>
  );
}
