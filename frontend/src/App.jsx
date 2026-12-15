import { Routes, Route, Navigate } from 'react-router-dom';
import SystemStatus from './pages/SystemStatus.jsx';

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<SystemStatus />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
