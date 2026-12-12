import { BrowserRouter, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { useEffect } from 'react'
import './App.css'
import './landing.css'
import './product.css'
import { AuthSessionBridge, RequireAuth, Shell } from './components/Layout'
import { LoginPage } from './pages/AuthPages'
import { DashboardPage } from './pages/DashboardPage'
import { HistoryReportsPage } from './pages/HistoryReportsPage'
import { PasswordCheckerPage } from './pages/PasswordCheckerPage'
import { ProfileSettingsPage } from './pages/ProfileSettingsPage'
import { ScannerPage } from './pages/ScannerPage'
import { WebsiteScannerPage } from './pages/WebsiteScannerPage'
import {
  AcademyPage, CommunityPage, DigitalArrestPage, EmergencyPage,
  GuardianPage, GuidedDemoPage, LandingPage, ProductInfoPage,
  UpiSafetyPage, UrlScannerPage,
} from './ProductPages'

function NotFound() {
  const navigate = useNavigate()
  return (
    <section className="panel not-found">
      <span className="section-kicker">404 · PAGE NOT FOUND</span>
      <h2>This Rakshak route is not available.</h2>
      <p>Return to your security overview or launch the guided demo.</p>
      <div className="hero-btn-group">
        <button type="button" className="primary-btn" onClick={() => navigate('/dashboard')}>
          Go to Overview
        </button>
        <button type="button" className="secondary-btn" onClick={() => navigate('/demo')}>
          Try Guided Demo
        </button>
      </div>
    </section>
  )
}

function ShareTargetPage() {
  const location = useLocation()
  const navigate = useNavigate()

  useEffect(() => {
    // Shared content arrives in a fragment so it is not sent in the follow-up request.
    const params = new URLSearchParams(location.hash.slice(1) || location.search)
    const sharedText = [params.get('title'), params.get('text'), params.get('url')]
      .map(value => value?.trim())
      .filter((value): value is string => Boolean(value))
      .join('\n')
      .slice(0, 10000)
    if (sharedText) window.sessionStorage.setItem('rakshak-shared-content', sharedText)
    navigate('/scanner', { replace: true })
  }, [navigate, location.hash, location.search])

  return <div className="auth-loading" role="status"><span>Opening shared content in the Rakshak scanner…</span></div>
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthSessionBridge>
        <Routes>
          <Route element={<Shell />}>
            <Route path="/" element={<LandingPage />} />
            <Route path="/landing" element={<LandingPage />} />
            <Route path="/demo" element={<GuidedDemoPage />} />
            <Route path="/share" element={<ShareTargetPage />} />
            <Route path="/login" element={<LoginPage key="login" initialMode="login" />} />
            <Route path="/signup" element={<LoginPage key="register" initialMode="register" />} />
            <Route path="/about" element={<ProductInfoPage type="about" />} />
            <Route path="/privacy" element={<ProductInfoPage type="privacy" />} />
            <Route path="/terms" element={<ProductInfoPage type="terms" />} />
            <Route path="/emergency" element={<EmergencyPage />} />

            <Route element={<RequireAuth />}>
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/website-scanner" element={<WebsiteScannerPage />} />
              <Route path="/scanner" element={<ScannerPage />} />
              <Route path="/url-scanner" element={<UrlScannerPage />} />
              <Route path="/upi" element={<UpiSafetyPage />} />
              <Route path="/password-checker" element={<PasswordCheckerPage />} />
              <Route path="/arrest" element={<DigitalArrestPage />} />
              <Route path="/guardian" element={<GuardianPage />} />
              <Route path="/community" element={<CommunityPage />} />
              <Route path="/academy" element={<AcademyPage />} />
              <Route path="/history" element={<HistoryReportsPage />} />
              <Route path="/reports" element={<HistoryReportsPage />} />
              <Route path="/family" element={<GuardianPage />} />
              <Route path="/profile" element={<ProfileSettingsPage />} />
              <Route path="/settings" element={<ProfileSettingsPage />} />
            </Route>

            <Route path="/classic/*" element={<Navigate to="/dashboard" replace />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </AuthSessionBridge>
    </BrowserRouter>
  )
}
