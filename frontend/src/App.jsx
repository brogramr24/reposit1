import { NavLink, Route, Routes } from 'react-router-dom'
import { Shield, LayoutDashboard, PlusCircle, FileUp, Home } from 'lucide-react'
import HomePage from './pages/HomePage'
import Dashboard from './pages/Dashboard'
import NewInvestigation from './pages/NewInvestigation'
import CaseWorkspace from './pages/CaseWorkspace'
const links = [["/", Home, "Home"], ["/dashboard", LayoutDashboard, "Dashboard"], ["/new", PlusCircle, "New Investigation"]]
export default function App() { return <div className="shell"><aside><div className="brand"><Shield /> Evidence<span>Agent</span></div><nav>{links.map(([to, Icon, label]) => <NavLink key={to} to={to} end={to === '/'}><Icon size={18}/>{label}</NavLink>)}</nav><div className="side-note"><FileUp size={18}/><small>Evidence stays under your control.</small></div></aside><main><Routes><Route path="/" element={<HomePage/>}/><Route path="/dashboard" element={<Dashboard/>}/><Route path="/new" element={<NewInvestigation/>}/><Route path="/investigations/:id" element={<CaseWorkspace/>}/></Routes></main></div> }
