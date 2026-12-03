/** The archive page's notice, bottom right. Clickable when it carries an action. */
import { motion, AnimatePresence } from 'framer-motion';
import type { ReportNotice } from './useReportNotice';

export function ReportToast({ notification, onDismiss }: { notification: ReportNotice; onDismiss: () => void }) {
  return (
    <AnimatePresence>
      {notification.show && (
        <motion.div
          initial={{ opacity: 0, y: 50, x: 50 }}
          animate={{ opacity: 1, y: 0, x: 0 }}
          exit={{ opacity: 0, scale: 0.9, y: 20 }}
          onClick={() => {
            if (notification.onClickAction) {
              notification.onClickAction();
              onDismiss();
            }
          }}
          className={`fixed bottom-6 right-6 z-50 flex items-center gap-3 px-4 py-3 rounded border shadow-lg backdrop-blur-md ${notification.onClickAction ? 'cursor-pointer hover:scale-105 transition-all' : ''} ${notification.type === 'success' ? 'bg-signal-strong/20 border-signal-strong/50' :
              notification.type === 'error' ? 'bg-risk-critical/20 border-risk-critical/50' :
                'bg-space-800/80 border-space-500/50'
            }`}
        >
          {notification.type === 'success' ? (
            <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-signal-strong" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
          ) : notification.type === 'error' ? (
            <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-risk-critical" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>
          ) : (
            <svg xmlns="http://www.w3.org/2000/svg" className="w-5 h-5 text-neon-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>
          )}
          <div className="flex flex-col">
            <span className={`text-[10px] font-tactical tracking-widest ${notification.type === 'success' ? 'text-signal-strong' :
                notification.type === 'error' ? 'text-risk-critical' : 'text-neon-400'
              }`}>
              SYSTEM MESSAGE
            </span>
            <span className="text-sm font-mono text-white">{notification.message}</span>
          </div>
          <button onClick={(e) => { e.stopPropagation(); onDismiss(); }} className="ml-4 text-gray-500 hover:text-white transition-colors">
            <svg xmlns="http://www.w3.org/2000/svg" className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
          </button>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
