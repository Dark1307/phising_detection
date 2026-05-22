import { useState } from 'react';
import './App.css';
import Scanner from './components/Scanner';
import Dashboard from './components/Dashboard';
import { Shield, Activity, FileSearch } from 'lucide-react';

function App() {
  const [activeTab, setActiveTab] = useState<'dashboard' | 'scanner'>('dashboard');

  return (
    <div className="app-container">
      <header className="app-header">
        <div className="header-logo">
          <Shield size={28} color="var(--accent-color)" />
          <h1>Phish<span className="text-accent">Guard</span> Platform</h1>
        </div>
        <nav className="header-nav">
          <button
            className={`nav-btn ${activeTab === 'dashboard' ? 'active' : ''}`}
            onClick={() => setActiveTab('dashboard')}
          >
            <Activity size={18} /> Dashboard
          </button>
          <button
            className={`nav-btn ${activeTab === 'scanner' ? 'active' : ''}`}
            onClick={() => setActiveTab('scanner')}
          >
            <FileSearch size={18} /> Scanner
          </button>
        </nav>
      </header>

      <main className="app-main">
        {activeTab === 'dashboard' ? <Dashboard /> : <Scanner />}
      </main>
    </div>
  );
}

export default App;
