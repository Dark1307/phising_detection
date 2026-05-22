import { useState } from 'react';
import axios, { AxiosError } from 'axios';
import { UploadCloud, Link as LinkIcon, Mail, FileText, AlertTriangle, ShieldCheck, Zap } from 'lucide-react';
import { SCAN_API_BASE } from '../api';
import './Scanner.css';

type ScanResultData = {
  risk_score: number;
  classification: string;
  summary: string;
  top_indicators: string[];
  recommended_action: string;
};

type ScanResult = ScanResultData | null;

function getErrorMessage(error: unknown) {
  if (axios.isAxiosError(error)) {
    const axiosError = error as AxiosError<{ detail?: string }>;
    return axiosError.response?.data?.detail ?? axiosError.message;
  }

  if (error instanceof Error) {
    return error.message;
  }

  return 'An error occurred during scanning.';
}

function Scanner() {
  const [activeMode, setActiveMode] = useState<'url' | 'email' | 'qr' | 'attachment'>('url');
  const [inputValue, setInputValue] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<ScanResult>(null);
  const [error, setError] = useState('');

  const handleScan = async () => {
    setLoading(true);
    setResult(null);
    setError('');

    try {
      const formData = new FormData();
      let endpoint = '';

      if (activeMode === 'url') {
        formData.append('url', inputValue);
        endpoint = `${SCAN_API_BASE}/url`;
      } else if (activeMode === 'email') {
        formData.append('content', inputValue);
        endpoint = `${SCAN_API_BASE}/email`;
      } else if (activeMode === 'qr' || activeMode === 'attachment') {
        if (!selectedFile) {
          throw new Error('Please select a file to scan.');
        }
        formData.append('file', selectedFile);
        endpoint = `${SCAN_API_BASE}/${activeMode}`;
      }

      const response = await axios.post<ScanResultData>(endpoint, formData);
      setResult(response.data);
    } catch (err: unknown) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  const getStatusColor = (classification: string) => {
    switch (classification.toLowerCase()) {
      case 'safe': return 'var(--status-safe)';
      case 'suspicious': return 'var(--status-suspicious)';
      case 'phishing': return 'var(--status-phishing)';
      default: return 'var(--text-muted)';
    }
  };

  return (
    <div className="scanner-container">
      <div className="card scanner-panel">
        <div className="scanner-header">
          <h2>Threat Scanner</h2>
          <p className="text-muted">Analyze URLs, Emails, QR Codes, and Attachments</p>
        </div>

        <div className="scanner-modes">
          <button className={`mode-btn ${activeMode === 'url' ? 'active' : ''}`} onClick={() => setActiveMode('url')}>
            <LinkIcon size={16} /> URL
          </button>
          <button className={`mode-btn ${activeMode === 'email' ? 'active' : ''}`} onClick={() => setActiveMode('email')}>
            <Mail size={16} /> Email Text
          </button>
          <button className={`mode-btn ${activeMode === 'qr' ? 'active' : ''}`} onClick={() => setActiveMode('qr')}>
            <UploadCloud size={16} /> QR Code
          </button>
          <button className={`mode-btn ${activeMode === 'attachment' ? 'active' : ''}`} onClick={() => setActiveMode('attachment')}>
            <FileText size={16} /> Attachment
          </button>
        </div>

        <div className="scanner-input-section">
          {(activeMode === 'url' || activeMode === 'email') ? (
            <textarea
              className="input-field scanner-textarea"
              placeholder={activeMode === 'url' ? "Enter URL to scan (e.g., http://suspicious-site.com)" : "Paste raw email headers and body here..."}
              value={inputValue}
              onChange={(event) => setInputValue(event.target.value)}
            />
          ) : (
            <div className="file-upload-area">
              <input
                type="file"
                id="file-upload"
                onChange={(event) => setSelectedFile(event.target.files ? event.target.files[0] : null)}
                accept={activeMode === 'qr' ? "image/*" : ".pdf,.docx,.xlsx,.zip"}
                hidden
              />
              <label htmlFor="file-upload" className="file-upload-label">
                <UploadCloud size={32} color="var(--accent-color)" />
                <p>{selectedFile ? selectedFile.name : `Drop ${activeMode === 'qr' ? 'image' : 'file'} here or click to upload`}</p>
              </label>
            </div>
          )}
        </div>

        <div className="scanner-actions">
          <button className="btn-primary scan-btn" onClick={handleScan} disabled={loading}>
            {loading ? <span className="loader"></span> : <><Zap size={16} /> Analyze Threat</>}
          </button>
        </div>

        {error && <div className="error-message">{error}</div>}
      </div>

      {result && (
        <div className="card result-panel">
          <div className="result-header">
            <h3>Analysis Report</h3>
            <span className={`status-badge ${result.classification.toLowerCase()}`}>
              {result.classification}
            </span>
          </div>

          <div className="result-score">
            <div className="score-circle" style={{ borderColor: getStatusColor(result.classification) }}>
              <span className="score-number" style={{ color: getStatusColor(result.classification) }}>
                {result.risk_score}
              </span>
              <span className="score-label">/100</span>
            </div>
            <div className="score-details">
              <h4>Threat Summary</h4>
              <p>{result.summary}</p>
            </div>
          </div>

          <div className="result-indicators">
            <h4>Top Contributing Indicators</h4>
            <ul>
              {result.top_indicators.map((indicator) => (
                <li key={indicator}><AlertTriangle size={14} color="var(--status-suspicious)" /> {indicator}</li>
              ))}
            </ul>
          </div>

          <div className="result-recommendation">
            <ShieldCheck size={20} color="#166534" />
            <div>
              <h4>Recommended Action</h4>
              <p>{result.recommended_action}</p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default Scanner;
