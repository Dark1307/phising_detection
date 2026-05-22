import { useCallback, useEffect, useState } from 'react';
import axios from 'axios';
import { Chart as ChartJS, ArcElement, Tooltip, Legend, CategoryScale, LinearScale, PointElement, LineElement } from 'chart.js';
import { Doughnut, Line } from 'react-chartjs-2';
import { Inbox, ShieldAlert, Globe, FileKey, MailCheck } from 'lucide-react';
import { API_BASE_URL } from '../api';
import './Dashboard.css';

ChartJS.register(ArcElement, Tooltip, Legend, CategoryScale, LinearScale, PointElement, LineElement);

type Stats = {
  total_scans: number;
  blocked: number;
  accuracy: number;
  safe: number;
  suspicious: number;
  phishing: number;
};

type RecentThreat = {
  id: number;
  type: string;
  target: string;
  score: number;
  status: string;
  time: string;
};

type DashboardData = {
  stats: Stats;
  recent_threats: RecentThreat[];
};

type MailStatus = {
  configured: boolean;
  email: string;
  server: string;
  folder: string;
  criteria: string;
  scanned_count: number;
};

type MailScanItem = {
  uid: string;
  sender: string;
  subject: string;
  risk_score: number;
  classification: string;
  recommended_action: string;
};

type MailScanResponse = {
  scanned: number;
  skipped: number;
  results: MailScanItem[];
};

function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [mailStatus, setMailStatus] = useState<MailStatus | null>(null);
  const [mailResults, setMailResults] = useState<MailScanItem[]>([]);
  const [mailSummary, setMailSummary] = useState('');
  const [mailLoading, setMailLoading] = useState(false);
  const [mailError, setMailError] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchStats = useCallback(async () => {
    try {
      const res = await axios.get<DashboardData>(`${API_BASE_URL}/api/stats`);
      setData(res.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchMailStatus = useCallback(async () => {
    try {
      const res = await axios.get<MailStatus>(`${API_BASE_URL}/api/mail/status`);
      setMailStatus(res.data);
    } catch (err) {
      console.error(err);
    }
  }, []);

  const scanMailbox = async (includeScanned = false) => {
    setMailLoading(true);
    setMailError('');
    setMailSummary('');

    try {
      const res = await axios.post<MailScanResponse>(`${API_BASE_URL}/api/mail/scan`, null, {
        params: { limit: 10, include_scanned: includeScanned },
      });
      setMailResults(res.data.results);
      setMailSummary(`Scanned ${res.data.scanned} message(s), skipped ${res.data.skipped} already scanned message(s).`);
      await fetchStats();
      await fetchMailStatus();
    } catch (err) {
      if (axios.isAxiosError(err)) {
        setMailError(err.response?.data?.detail ?? err.message);
      } else if (err instanceof Error) {
        setMailError(err.message);
      } else {
        setMailError('Mailbox scan failed.');
      }
    } finally {
      setMailLoading(false);
    }
  };

  useEffect(() => {
    const initialFetch = window.setTimeout(() => {
      void fetchStats();
      void fetchMailStatus();
    }, 0);
    const interval = setInterval(fetchStats, 5000);
    return () => {
      window.clearTimeout(initialFetch);
      clearInterval(interval);
    };
  }, [fetchStats, fetchMailStatus]);

  if (loading || !data) {
    return <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)' }}>Loading live data...</div>;
  }

  const doughnutData = {
    labels: ['Safe', 'Suspicious', 'Phishing'],
    datasets: [
      {
        data: [data.stats.safe, data.stats.suspicious, data.stats.phishing],
        backgroundColor: ['#059669', '#d97706', '#dc2626'],
        borderWidth: 0,
      },
    ],
  };

  const lineData = {
    labels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
    datasets: [
      {
        label: 'Threats Blocked',
        data: [0, 0, 0, 0, 0, 0, data.stats.blocked],
        borderColor: '#2563eb',
        backgroundColor: 'rgba(37, 99, 235, 0.1)',
        fill: true,
        tension: 0.4,
      },
    ],
  };

  const chartOptions = {
    responsive: true,
    plugins: {
      legend: {
        position: 'bottom' as const,
        labels: { color: '#4b5563', usePointStyle: true, padding: 20 }
      }
    }
  };

  const lineOptions = {
    ...chartOptions,
    scales: {
      x: { grid: { color: '#f3f4f6' }, ticks: { color: '#6b7280' } },
      y: { grid: { color: '#f3f4f6' }, ticks: { color: '#6b7280' } }
    }
  };

  return (
    <div className="dashboard-container">
      <div className="stats-grid">
        <div className="card stat-card">
          <div className="stat-icon" style={{ backgroundColor: '#eff6ff', color: '#2563eb' }}>
            <Globe />
          </div>
          <div className="stat-info">
            <h3>{data.stats.total_scans}</h3>
            <p>Total Scans</p>
          </div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ backgroundColor: '#d1fae5', color: '#059669' }}>
            <MailCheck />
          </div>
          <div className="stat-info">
            <h3>{data.stats.safe}</h3>
            <p>Safe Inputs</p>
          </div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ backgroundColor: '#fee2e2', color: '#dc2626' }}>
            <ShieldAlert />
          </div>
          <div className="stat-info">
            <h3>{data.stats.blocked}</h3>
            <p>Threats Blocked</p>
          </div>
        </div>
        <div className="card stat-card">
          <div className="stat-icon" style={{ backgroundColor: '#f3f4f6', color: '#4b5563' }}>
            <FileKey />
          </div>
          <div className="stat-info">
            <h3>{data.stats.accuracy}%</h3>
            <p>Detection Accuracy</p>
          </div>
        </div>
      </div>

      <div className="charts-grid">
        <div className="card chart-card">
          <h3>Risk Distribution</h3>
          {data.stats.total_scans > 0 ? (
            <div className="chart-wrapper doughnut">
              <Doughnut data={doughnutData} options={chartOptions} />
            </div>
          ) : (
            <p style={{ textAlign: 'center', color: '#6b7280', marginTop: '40px' }}>No scans yet.</p>
          )}
        </div>

        <div className="card chart-card col-span-2">
          <h3>Threats Over Time</h3>
          <div className="chart-wrapper">
            <Line data={lineData} options={lineOptions} />
          </div>
        </div>
      </div>

      <div className="card mail-verifier">
        <div className="mail-verifier-header">
          <div>
            <h3>Mailbox Verification</h3>
            <p>
              {mailStatus?.configured
                ? `${mailStatus.email} via ${mailStatus.server} / ${mailStatus.folder}`
                : 'Mail account is not configured'}
            </p>
          </div>
          <div className="mail-actions">
          <button className="btn-primary mail-scan-btn" onClick={() => void scanMailbox(false)} disabled={mailLoading || !mailStatus?.configured}>
            <Inbox size={16} /> {mailLoading ? 'Scanning...' : 'Scan Mailbox'}
          </button>
          <button className="btn-secondary mail-scan-btn" onClick={() => void scanMailbox(true)} disabled={mailLoading || !mailStatus?.configured}>
            Rescan Latest
          </button>
          </div>
        </div>

        <div className="mail-meta">
          <span>Criteria: {mailStatus?.criteria ?? 'Unknown'}</span>
          <span>Already scanned: {mailStatus?.scanned_count ?? 0}</span>
          <span>Batch size: 10 latest matches</span>
        </div>

        {mailError && <div className="mail-error">{mailError}</div>}
        {mailSummary && <div className="mail-summary">{mailSummary}</div>}

        <div className="mail-results">
          {mailResults.length === 0 ? (
            <p className="mail-empty">No visible results yet. If all messages were skipped, use Rescan Latest.</p>
          ) : (
            mailResults.map((mail) => (
              <div key={mail.uid} className="mail-result-item">
                <div>
                  <h4>{mail.subject}</h4>
                  <p>{mail.sender}</p>
                </div>
                <div className="mail-result-score">
                  <span>Score: {mail.risk_score}</span>
                  <span className={`status-badge ${mail.classification.toLowerCase()}`}>{mail.classification}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      <div className="card recent-threats">
        <div className="recent-threats-header">
          <h3>Live Threat Feed</h3>
          <button className="btn-secondary">View All</button>
        </div>
        <div className="threats-list">
          {data.recent_threats.length === 0 ? (
            <p style={{ color: '#6b7280' }}>No recent threats detected.</p>
          ) : (
            data.recent_threats.map((threat) => (
              <div key={threat.id} className="threat-item">
                <div className="threat-main">
                  <span className={`status-indicator ${threat.status.toLowerCase()}`}></span>
                  <div>
                    <h4>{threat.target}</h4>
                    <p>{threat.type} - {threat.time}</p>
                  </div>
                </div>
                <div className="threat-score">
                  <span className="score-value">Score: {threat.score}</span>
                  <span className={`status-badge ${threat.status.toLowerCase()}`}>{threat.status}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

export default Dashboard;
