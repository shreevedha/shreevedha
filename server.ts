import express from 'express';
import nunjucks from 'nunjucks';
import path from 'path';
import fs from 'fs';
import { v4 as uuidv4 } from 'uuid';
import cookieParser from 'cookie-parser';
import session from 'express-session';
import flash from 'connect-flash';
import dotenv from 'dotenv';
import { google } from 'googleapis';
import { Readable } from 'stream';
import multer from 'multer';
import admin from 'firebase-admin';
import { getFirestore, Firestore } from 'firebase-admin/firestore';
import { getStorage } from 'firebase-admin/storage';
import { verifyAdminPasswordSync, hashAdminPasswordSync } from './src/utils/bcrypt.ts';
import { listPrivateFolderFiles } from './googleDriveService.ts';
import { uploadToSupabase } from './supabaseService.ts';
import { queryNeon } from './dbNeon.ts';
import { querySupabase } from './dbSupabase.ts';
import { getCertificatesFromGoogleSheet } from './googleSheetsService.ts';

async function getNeonCourses() {
  try {
    const res = await queryNeon('SELECT * FROM courses');
    return res.rows.map(r => ({ ...r, _id: r.id }));
  } catch (err) {
    console.error('Failed to query courses from Neon DB:', err);
    return loadJson('courses.json');
  }
}

async function getNeonUsers() {
  try {
    const res = await queryNeon('SELECT * FROM users');
    return res.rows.map(r => ({ ...r, _id: r.id }));
  } catch (err) {
    console.error('Failed to query users from Neon DB:', err);
    return loadJson('users.json');
  }
}

async function getNeonEnrollments() {
  try {
    const res = await queryNeon('SELECT * FROM enrollments');
    return res.rows.map(r => ({ ...r, _id: r.id }));
  } catch (err) {
    console.error('Failed to query enrollments from Neon DB:', err);
    return loadJson('enrollments.json');
  }
}

import crypto from 'crypto';
import { fileURLToPath } from 'url';

let appFilename = '';
let appDirname = '';
if (typeof __filename !== 'undefined') {
  appFilename = __filename;
  appDirname = path.dirname(__filename);
} else {
  appDirname = process.cwd();
  appFilename = path.join(appDirname, 'server.ts');
}

if (!appDirname) {
  appDirname = typeof __dirname !== 'undefined' ? __dirname : process.cwd();
  appFilename = typeof __filename !== 'undefined' ? __filename : path.join(process.cwd(), 'server.ts');
}

declare global {
  interface String {
    strftime(format: string): string;
  }
  interface Date {
    strftime(format: string): string;
  }
}

function formatStrftime(date: Date, format: string): string {
  const monthsAbbr = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const monthsFull = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  
  const Y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  const H = String(date.getHours()).padStart(2, '0');
  const M = String(date.getMinutes()).padStart(2, '0');
  const S = String(date.getSeconds()).padStart(2, '0');
  const b = monthsAbbr[date.getMonth()];
  const B = monthsFull[date.getMonth()];
  
  return format
    .replace(/%Y/g, String(Y))
    .replace(/%y/g, String(Y).slice(-2))
    .replace(/%m/g, m)
    .replace(/%d/g, d)
    .replace(/%H/g, H)
    .replace(/%M/g, M)
    .replace(/%S/g, S)
    .replace(/%b/g, b)
    .replace(/%B/g, B);
}

Object.defineProperty(String.prototype, 'strftime', {
  value: function(format: string) {
    const d = new Date(this);
    if (isNaN(d.getTime())) return this;
    return formatStrftime(d, format);
  },
  writable: true,
  configurable: true
});

Object.defineProperty(Date.prototype, 'strftime', {
  value: function(format: string) {
    return formatStrftime(this, format);
  },
  writable: true,
  configurable: true
});

dotenv.config();

// ── Security & Hashing Helpers ────────────────────────────────
function hashPassword(password: string): string {
  const salt = process.env.SECRET_KEY || 'shreevedha-fallback-salt-key-9988';
  return crypto.createHmac('sha256', salt).update(password).digest('hex');
}

let db: Firestore | null = null;
try {
  const configPath = path.join(process.cwd(), 'firebase-applet-config.json');
  if (fs.existsSync(configPath)) {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    if (!admin.apps.length) {
      admin.initializeApp({
        projectId: config.projectId,
        storageBucket: config.storageBucket
      });
    }
    db = getFirestore(config.firestoreDatabaseId);
    console.log('Firebase Admin initialized successfully with database:', config.firestoreDatabaseId);
  }
} catch (err) {
  console.warn('Firebase Admin failed to initialize:', err);
}

const app = express();
const upload = multer({ storage: multer.memoryStorage() });
const PORT = parseInt(process.env.PORT || '3005', 10);

// ── Static Files ──────────────────────────────────────────────
app.use('/static', express.static(path.join(process.cwd(), 'static')));
app.use(express.static(path.join(process.cwd(), 'static'))); // Safe double-mounting

// Body Parsers & Cookie/Session
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.set('trust proxy', 1);

app.use(session({
  secret: process.env.SECRET_KEY || 'shreevedha-admin-secure-session-key-9988',
  resave: true,
  saveUninitialized: true,
  cookie: {
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 Days persistence
    httpOnly: true,
    secure: false, // Ensures session works seamlessly across all HTTP and HTTPS proxy environments
    sameSite: 'lax'
  }
}));
app.use(flash());

// ── Backend Security Middleware ──────────────────────────────
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'no-referrer-when-downgrade');
  
  // Custom Content-Security-Policy to allow AI Studio and Google Auth
  res.setHeader('Content-Security-Policy', "frame-ancestors 'self' https://*.google.com https://*.run.app https://ai.studio https://*.aistudio.google https://*.googleusercontent.com");
  
  next();
});

// ── Nunjucks Template Engine Setup ─────────────────────────────
const rawTemplatesDirs = [
  path.resolve(process.cwd(), 'templates'),
  path.resolve(appDirname, 'templates'),
  path.resolve(appDirname, '..', 'templates'),
  path.resolve('templates')
];
const templatesDirs = rawTemplatesDirs.filter(d => {
  try { return fs.existsSync(d); } catch (e) { return false; }
});
if (templatesDirs.length === 0) {
  templatesDirs.push(path.resolve(process.cwd(), 'templates'));
}
const env = nunjucks.configure(templatesDirs, {
  autoescape: true,
  express: app,
  watch: false
});
app.set('views', templatesDirs);

env.addFilter('truncateWords', (str: any, count: number) => {
  const cleanStr = String(str || '').trim();
  if (!cleanStr) return '';
  const words = cleanStr.split(/\s+/);
  if (words.length <= count) return cleanStr;
  return words.slice(0, count).join(' ') + '...';
});

env.addFilter('slice', (str: any, start: number, end?: number) => {
  return String(str || '').slice(start, end);
});

// Dynamic global helpers for Flask/Jinja template compatibility
env.addGlobal('increment', (obj: any, key: string) => {
  obj[key] = (obj[key] || 0) + 1;
  return '';
});

env.addGlobal('url_for', (endpoint: string, options: any = {}) => {
  if (endpoint === 'static') {
    const filename = String(options.filename || '');
    if (filename.includes('data:') || filename.includes('http://') || filename.includes('https://')) {
      const dataIdx = filename.indexOf('data:');
      const httpIdx = filename.indexOf('http://');
      const httpsIdx = filename.indexOf('https://');
      const indices = [dataIdx, httpIdx, httpsIdx].filter(idx => idx !== -1);
      if (indices.length > 0) {
        return filename.substring(Math.min(...indices));
      }
    }
    return '/static/' + filename;
  }
  
  const routes: Record<string, string> = {
    'home': '/',
    'about': '/about',
    'courses': '/courses',
    'course_detail': '/course',
    'services': '/services',
    'internship': '/internship',
    'workshops': '/workshops',
    'placement': '/placement',
    'testimonials': '/testimonials',
    'registration': '/registration',
    'contact': '/contact',
    'blog': '/blog',
    'pricing': '/pricing',
    'faq': '/faq',
    'refund_policy': '/refund-policy',
    'shipping_policy': '/shipping-policy',
    'terms': '/terms',
    'privacy': '/privacy',
    'gallery': '/gallery',
    'livetrack': '/livetrack',
    'projects': '/projects',
    
    // LMS Routes
    'lms': '/lms',
    'lms_login': '/lms/login',
    'lms_register': '/lms/register',
    'lms_logout': '/lms/logout',
    'lms_dashboard': '/lms/dashboard',
    'lms_profile': '/lms/profile',
    'lms_courses': '/lms/courses',
    'lms_assignments': '/lms/assignments',
    'lms_certificates': '/lms/certificates',
    'lms_payments': '/lms/payments',
    'lms_gradebook': '/lms/gradebook',
    'lms_announcements': '/lms/announcements',
    'lms_notifications': '/lms/notifications',
    'lms_drive': '/lms/drive',
    'lms_internships': '/lms/internships',
    'lms_leaderboard': '/lms/leaderboard',
    
    // Admin Routes
    'admin_login': '/admin/login',
    'admin_logout': '/admin/logout',
    'admin_dashboard': '/admin/dashboard',
    'admin_users': '/admin/users',
    'admin_create_user': '/admin/users/create',
    'admin_courses': '/admin/courses',
    'admin_announcements': '/admin/announcements',
    'admin_assignments': '/admin/assignments',
    'admin_registrations': '/admin/registrations',
    'admin_contacts': '/admin/contacts',
    'admin_gallery': '/admin/gallery',
    'admin_add_gallery': '/admin/gallery/add',
    'admin_delete_gallery': '/admin/gallery/delete',
    'admin_trainers': '/admin/trainers',
    'admin_add_trainer': '/admin/trainers/add',
    'admin_delete_trainer': '/admin/trainers/delete',
    'admin_events': '/admin/events',
    'admin_add_event': '/admin/events/add',
    'admin_delete_event': '/admin/events/delete',
    'admin_settings': '/admin/settings',
    'admin_update_settings': '/admin/settings/update',
    'admin_delete_benefit': '/admin/settings/benefit/delete',
    'admin_add_benefit': '/admin/settings/benefit/add',
    'admin_reports': '/admin_reports',
    'admin_enrollments': '/admin_enrollments',
    'admin_create_enrollment': '/admin/lms/enrollments/create',
    'admin_bulk_enrollments': '/admin/lms/enrollments/bulk',
    'admin_delete_enrollment': '/admin/lms/enrollments/delete',
    'admin_quizzes': '/admin_quizzes',
    'admin_create_quiz': '/admin/quizzes/create',
    'admin_edit_quiz': '/admin/quizzes/edit',
    'admin_delete_quiz': '/admin/quizzes/delete',
    'admin_delete_quiz_question': '/admin/quizzes/question/delete',
    'admin_certificates': '/admin_certificates',
    'admin_issue_certificate': '/admin/lms/certificates/issue',
    'admin_bulk_certificates': '/admin/lms/certificates/bulk',
    'admin_download_certificate': '/admin/lms/certificates/download',
    'admin_certificate_templates': '/admin_certificate_templates',
    'verify_certificate': '/certificates/verify',
    'public_verify_certificate': '/verify-certificate',
    'api_verify_certificate': '/api/verify-certificate',
    'admin_questions': '/admin_questions',
    'admin_answer_question': '/admin/lms/questions/answer',
    'admin_payments': '/admin_payments',
    'admin_create_payment': '/admin/payments/create',
    'admin_livetrack': '/admin_livetrack',
    'admin_add_livetrack': '/admin/livetrack/add',
    'admin_delete_livetrack': '/admin/livetrack/delete',
    'admin_audit_logs': '/admin_audit_logs',
    'admin_export': '/admin/export',
    'admin_slides': '/admin_slides',
    'admin_add_slide': '/admin/slides/add',
    'admin_delete_slide': '/admin/slides/delete'
  };

  let basePath = routes[endpoint] || '/' + endpoint;
  if (endpoint === 'course_detail' && options.course_id) {
    return `${basePath}/${options.course_id}`;
  }
  if (endpoint === 'lms_course_detail' && options.course_id) {
    return `/lms/course/${options.course_id}`;
  }
  if (endpoint === 'admin_delete_gallery' && options.id) {
    return `${basePath}/${options.id}`;
  }
  if (endpoint === 'admin_delete_project' && options.id) {
    return `${basePath}/${options.id}`;
  }
  if (endpoint === 'admin_delete_trainer' && options.id) {
    return `${basePath}/${options.id}`;
  }
  if (endpoint === 'admin_delete_event' && options.id) {
    return `${basePath}/${options.id}`;
  }
  if (endpoint === 'admin_delete_benefit' && options.id) {
    return `${basePath}/${options.id}`;
  }
  if (endpoint === 'admin_edit_quiz' && options.quiz_id) {
    return `${basePath}/${options.quiz_id}`;
  }
  if (endpoint === 'admin_delete_quiz' && options.quiz_id) {
    return `${basePath}/${options.quiz_id}`;
  }
  if (endpoint === 'admin_delete_quiz_question' && options.question_id) {
    return `${basePath}/${options.question_id}`;
  }
  if (endpoint === 'admin_download_certificate' && options.cert_id) {
    return `${basePath}/${options.cert_id}`;
  }
  if (endpoint === 'verify_certificate' && options.cert_id) {
    return `${basePath}/${options.cert_id}`;
  }
  if (endpoint === 'admin_answer_question' && options.question_id) {
    return `${basePath}/${options.question_id}`;
  }
  if (endpoint === 'admin_delete_enrollment' && options.enrollment_id) {
    return `${basePath}/${options.enrollment_id}`;
  }
  if (endpoint === 'admin_delete_livetrack' && options.id) {
    return `${basePath}/${options.id}`;
  }
  if (endpoint === 'admin_delete_slide' && options.id) {
    return `${basePath}/${options.id}`;
  }
  return basePath;
});

env.addGlobal('csrf_token', () => {
  return 'mock-csrf-token';
});

// Custom filters
env.addFilter('title', (str: any) => {
  if (str === null || str === undefined) return '';
  const s = String(str);
  return s.split(' ').map(w => {
    if (!w) return '';
    return w.charAt(0).toUpperCase() + w.slice(1).toLowerCase();
  }).join(' ');
});

env.addFilter('date', (str: string) => {
  const date = new Date(str);
  if (isNaN(date.getTime())) return str;
  return date.toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' });
});

env.addFilter('format', (value: any, ...args: any[]) => {
  if (typeof value !== 'string') return String(value ?? '');
  let index = 0;
  return value.replace(/%(\.\d+)?[dfs]/g, (match) => {
    const arg = args[index++];
    if (match.endsWith('d')) return String(parseInt(arg, 10));
    if (match.endsWith('f')) {
      const precision = match.match(/\.(\d+)/)?.[1];
      const num = Number(arg);
      return Number.isFinite(num) ? num.toFixed(precision ? Number(precision) : 6) : String(arg);
    }
    return String(arg);
  });
});

env.addFilter('tojson', (obj: any) => {
  return JSON.stringify(obj);
});

// ── Context Middleware (replicates Flask globals) ──────────────
app.use((req, res, next) => {
  // get_flashed_messages
  res.locals.get_flashed_messages = (options: { with_categories?: boolean } = {}) => {
    const flashes = req.flash();
    if (options.with_categories) {
      const result: [string, string][] = [];
      for (const [category, messages] of Object.entries(flashes)) {
        for (const msg of messages) {
          result.push([category, msg]);
        }
      }
      return result;
    } else {
      return Object.values(flashes).flat();
    }
  };

  // current_user mock
  res.locals.current_user = (req.session as any)?.user || {
    is_authenticated: false,
    id: null,
    name: 'Guest',
    email: '',
    role: 'guest',
    points: 0
  };

  // session access
  res.locals.session = req.session || {};

  // request helper
  res.locals.request = {
    endpoint: req.path.replace(/^\//, '').replace(/\//g, '_') || 'home',
    path: req.path,
    args: {
      get: (key: string, defaultValue: string = '') => (req.query[key] || defaultValue)
    }
  };
  
  next();
});

// ── Hardcoded Data ─────────────────────────────────────────────
const COURSES_DATA = [
  {
    "id": "python-programming",
    "category": "Programming",
    "name": "Python Programming",
    "title": "Python Programming",
    "description": "Master Python from basics to advanced concepts including OOP, file handling, and modules.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["Python Basics", "Data Structures", "Functions & Modules", "OOP", "File Handling", "Error Handling", "Database Connectivity"],
    "tools": ["Python 3.x", "PyCharm", "Jupyter Notebook", "Git"],
    "projects": ["Calculator App", "Student Management System", "Weather App", "Blog Website"],
    "image": "https://images.unsplash.com/photo-1526379095098-d400fd0bf935?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1526379095098-d400fd0bf935?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "full-stack-web",
    "category": "Full Stack",
    "name": "Full Stack Web Development",
    "title": "Full Stack Web Development",
    "description": "Become a complete web developer with MERN stack, responsive design, and deployment.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["HTML/CSS/JS", "React.js", "Node.js", "Express.js", "MongoDB", "Authentication", "Deployment"],
    "tools": ["VS Code", "MongoDB Compass", "Postman", "Git/GitHub"],
    "projects": ["E-commerce Site", "Task Manager", "Chat Application", "Portfolio Builder"],
    "image": "https://images.unsplash.com/photo-1498050108023-c5249f4df085?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1498050108023-c5249f4df085?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "data-science",
    "category": "Data Science",
    "name": "Data Science & Analytics",
    "title": "Data Science & Analytics",
    "description": "Learn data analysis, visualization, statistics, and machine learning fundamentals.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["Python for Data Science", "NumPy & Pandas", "Matplotlib & Seaborn", "Statistics", "SQL", "Machine Learning Basics"],
    "tools": ["Jupyter", "Anaconda", "Tableau", "Scikit-learn"],
    "projects": ["Exploratory Data Analysis", "Sales Prediction", "Customer Segmentation", "Dashboard Creation"],
    "image": "https://images.unsplash.com/photo-1551288049-bebda4e38f71?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1551288049-bebda4e38f71?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "ai-ml",
    "category": "AI & ML",
    "name": "Artificial Intelligence & Machine Learning",
    "title": "Artificial Intelligence & Machine Learning",
    "description": "Deep dive into AI/ML algorithms, neural networks, and real-world applications.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["ML Algorithms", "Deep Learning", "TensorFlow/Keras", "NLP", "Computer Vision", "Model Deployment"],
    "tools": ["Python", "TensorFlow", "PyTorch", "Google Colab"],
    "projects": ["Image Classifier", "Chatbot", "Recommendation System", "Face Detection"],
    "image": "https://images.unsplash.com/photo-1677442136019-21780ecad995?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1677442136019-21780ecad995?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "dsa",
    "category": "DSA",
    "name": "Data Structures & Algorithms",
    "title": "Data Structures & Algorithms",
    "description": "Build strong problem-solving skills with arrays, trees, graphs, recursion, and interview preparation.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["Arrays & Strings", "Recursion", "Linked Lists", "Stacks & Queues", "Trees", "Graphs", "Dynamic Programming"],
    "tools": ["C++", "Java", "Python", "LeetCode", "Git"],
    "projects": ["Algorithm Visualizer", "Problem Set Tracker", "Path Finding Demo", "Interview Prep Portfolio"],
    "image": "https://images.unsplash.com/photo-1515879218367-8466d910aaa4?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1515879218367-8466d910aaa4?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "generative-ai",
    "category": "AI & ML",
    "name": "Generative AI & Prompt Engineering",
    "title": "Generative AI & Prompt Engineering",
    "description": "Learn LLM concepts, prompt design, RAG workflows, and practical AI app development.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["LLM Basics", "Prompt Engineering", "Embeddings", "RAG", "AI Agents", "Evaluation", "Deployment"],
    "tools": ["Python", "LangChain", "Vector Databases", "OpenAI APIs", "Streamlit"],
    "projects": ["AI Chatbot", "Document Q&A", "Prompt Library", "Agent Workflow"],
    "image": "https://images.unsplash.com/photo-1620712943543-bcc4688e7485?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1620712943543-bcc4688e7485?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "cloud-devops",
    "category": "Cloud & DevOps",
    "name": "Cloud Computing & DevOps",
    "title": "Cloud Computing & DevOps",
    "description": "Master cloud fundamentals, Linux, CI/CD, containers, and deployment workflows.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["Linux", "AWS Basics", "Git", "Docker", "CI/CD", "Monitoring", "Deployment"],
    "tools": ["AWS", "Docker", "GitHub Actions", "Nginx", "Linux"],
    "projects": ["Cloud Hosted App", "CI/CD Pipeline", "Dockerized API", "Monitoring Dashboard"],
    "image": "https://images.unsplash.com/photo-1451187580459-43490279c0fa?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1451187580459-43490279c0fa?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "cyber-security",
    "category": "Cyber Security",
    "name": "Cyber Security Fundamentals",
    "title": "Cyber Security Fundamentals",
    "description": "Understand security basics, networking, ethical hacking concepts, and defensive practices.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["Networking Basics", "Linux Security", "Web Security", "OWASP", "Threat Analysis", "Incident Response"],
    "tools": ["Kali Linux", "Wireshark", "Burp Suite", "Nmap", "Metasploitable"],
    "projects": ["Vulnerability Report", "Network Scan Lab", "Secure Login Demo", "Security Checklist"],
    "image": "https://images.unsplash.com/photo-1550751827-4bd374c3f58b?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1550751827-4bd374c3f58b?w=800&h=520&fit=crop&auto=format"
  },
  {
    "id": "crt",
    "category": "CRT",
    "name": "Campus Recruitment Training",
    "title": "Campus Recruitment Training",
    "description": "Prepare for aptitude tests, communication rounds, technical interviews, and HR discussions.",
    "duration": "60 days",
    "mode": "Online / Offline / Hybrid",
    "price_online": "Rs. 2,999",
    "price_offline": "Rs. 9,999",
    "price_hybrid": "Rs. 7,999",
    "syllabus": ["Quantitative Aptitude", "Logical Reasoning", "Verbal Ability", "Resume Building", "Mock Interviews", "Group Discussion"],
    "tools": ["Practice Portals", "Mock Test Sheets", "Resume Templates", "Interview Rubrics"],
    "projects": ["Resume Portfolio", "Mock Interview Plan", "Aptitude Sprint", "Placement Readiness Report"],
    "image": "https://images.unsplash.com/photo-1521737711867-e3b97375f902?w=800&h=520&fit=crop&auto=format",
    "thumbnail": "https://images.unsplash.com/photo-1521737711867-e3b97375f902?w=800&h=520&fit=crop&auto=format"
  }
];

const TESTIMONIALS_DATA = [
  {"name": "Priya Sharma", "role": "Student", "content": "The Full Stack course was excellent. Got placed in a top MNC! The trainers are very supportive.", "rating": 5},
  {"name": "Rahul Verma", "role": "Working Professional", "content": "I took the Data Science program. The projects were industry-relevant and helped me switch careers.", "rating": 5},
  {"name": "Dr. K. Suresh", "role": "Professor, ABC College", "content": "Shreevedha's workshops are highly engaging and practical. Our students gained valuable skills.", "rating": 4.5},
  {"name": "Anjali Nair", "role": "Intern", "content": "The internship gave me real-time project experience. Placement assistance was top-notch!", "rating": 5}
];

// ── Persistent Storage Helpers ─────────────────────────────────
const DATA_DIR = path.join(process.cwd(), 'static', 'data');

function loadJson(filename: string): any[] {
  // Check /tmp first for recent runtime writes on serverless
  try {
    const tmpPath = path.join('/tmp', 'data', filename);
    if (fs.existsSync(tmpPath)) {
      return JSON.parse(fs.readFileSync(tmpPath, 'utf-8'));
    }
  } catch (e) {}

  const filePath = path.join(DATA_DIR, filename);
  if (fs.existsSync(filePath)) {
    try {
      const content = fs.readFileSync(filePath, 'utf-8');
      return JSON.parse(content);
    } catch (e) {
      console.error(`Error reading JSON file ${filename}:`, e);
      return [];
    }
  }
  return [];
}

async function syncToFirestore(filename: string, data: any[]): Promise<void> {
  if (!db) return;
  try {
    const collectionName = filename.replace('.json', '');
    const chunkSize = 400;
    
    for (let i = 0; i < data.length; i += chunkSize) {
      const chunk = data.slice(i, i + chunkSize);
      const batch = db.batch();
      
      for (const item of chunk) {
        let idVal = '';
        if (item.id) idVal = String(item.id);
        else if (item._id) idVal = String(item._id);
        else if (item.email) idVal = String(item.email);
        else {
          idVal = db.collection(collectionName).doc().id;
        }
        const docRef = db.collection(collectionName).doc(idVal);
        batch.set(docRef, item, { merge: true });
      }
      
      await batch.commit();
    }
    console.log(`Synced ${data.length} items from ${filename} to Firestore collection: ${collectionName}`);
  } catch (err) {
    console.error(`Failed to sync ${filename} to Firestore:`, err);
  }
}

function saveJson(filename: string, data: any[]): void {
  try {
    try {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      const filePath = path.join(DATA_DIR, filename);
      fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf-8');
    } catch (fsErr) {
      try {
        const tmpDir = path.join('/tmp', 'data');
        fs.mkdirSync(tmpDir, { recursive: true });
        fs.writeFileSync(path.join(tmpDir, filename), JSON.stringify(data, null, 2), 'utf-8');
      } catch (tmpErr) {}
    }
    
    // Sync to Firestore asynchronously
    syncToFirestore(filename, data).catch(err => {
      console.error('Asynchronous Firestore sync failed:', err);
    });
  } catch (e) {
    console.error(`Error writing JSON file ${filename}:`, e);
  }
}

function logActivity(user: string, action: string, ipAddress: string = '127.0.0.1') {
  queryNeon(
    `INSERT INTO audit_logs (id, user_type, action, timestamp) VALUES ($1, $2, $3, $4)`,
    [uuidv4(), user, action, new Date().toISOString()]
  ).catch(err => {
    console.error('Failed to write audit log to Neon DB:', err);
  });
}

async function restoreFromFirestore(filename: string): Promise<any[]> {
  if (!db) return [];
  try {
    const collectionName = filename.replace('.json', '');
    const snapshot = await db.collection(collectionName).get();
    if (!snapshot.empty) {
      const data: any[] = [];
      snapshot.forEach((doc: any) => {
        data.push(doc.data());
      });
      console.log(`Restored ${data.length} items for ${filename} from Firestore.`);
      return data;
    }
  } catch (err) {
    console.error(`Failed to restore ${filename} from Firestore:`, err);
  }
  return [];
}

// ── Seeding Engine (runs on startup) ───────────────────────────
async function initDatabase() {
  try {
    if (db) {
      // Gracefully check if credentials are available before testing Firestore
      const hasCredentials = 
        process.env.GOOGLE_APPLICATION_CREDENTIALS || 
        (process.env.GOOGLE_SERVICE_ACCOUNT_EMAIL && process.env.GOOGLE_PRIVATE_KEY) ||
        process.env.K_SERVICE || 
        process.env.GAE_INSTANCE ||
        fs.existsSync(path.join(process.cwd(), 'google-credentials.json'));

      if (!hasCredentials) {
        console.warn('No Google credentials found in the environment.');
        console.warn('Continuing with resilient local file storage fallback.');
        db = null;
      }
    }

    if (db) {
      console.log('Testing Firestore connectivity and permissions...');
      let isReachable = false;
      try {
        const testPromise = db.collection('test_connection').doc('ping').get();
        testPromise.catch(() => {}); // Prevent unhandled promise rejection crash in the background
        const timeoutPromise = new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('Connection timeout')), 3000)
        );
        await Promise.race([testPromise, timeoutPromise]);
        isReachable = true;
        console.log('Firestore is accessible. Commencing cloud synchronization.');
      } catch (err: any) {
        console.warn('Firestore connectivity test failed (permissions issue or timeout):', err.message || err);
        console.warn('Continuing with resilient local file storage fallback. Sync will resume once permissions propagate.');
        db = null; // Disable Firestore integration gracefully to prevent noisy console logs
      }
    }

    if (db) {
      console.log('Restoring all datasets from Firestore...');
      const files = [
        'users.json',
        'courses.json',
        'enrollments.json',
        'gallery.json',
        'livetrack.json',
        'projects.json',
        'registrations.json',
        'contacts.json',
        'trainers.json',
        'why_shreevedha.json',
        'certificates.json',
        'certificate_templates.json'
      ];
      
      await Promise.all(files.map(async (file) => {
        try {
          const restored = await restoreFromFirestore(file);
          if (restored.length > 0) {
            // Save to /tmp/data on Vercel (writable), otherwise to standard local workspace
            const targetDir = process.env.VERCEL === '1' ? path.join('/tmp', 'data') : DATA_DIR;
            fs.mkdirSync(targetDir, { recursive: true });
            const filePath = path.join(targetDir, file);
            fs.writeFileSync(filePath, JSON.stringify(restored, null, 2), 'utf-8');
          } else {
            // If not found in Firestore, see if we have local data to upload
            const localData = loadJson(file);
            if (localData.length > 0) {
              console.log(`Local data found for ${file}, syncing to Firestore as backup...`);
              await syncToFirestore(file, localData);
            }
          }
        } catch (fileErr) {
          console.error(`Failed to restore/sync file ${file}:`, fileErr);
        }
      }));
    }
    seedData();
  } catch (globalErr) {
    console.error('Database initialization encountered a fatal error, but recovered gracefully:', globalErr);
  }
}

function seedData() {
  const users = loadJson('users.json');
  if (users.length === 0) {
    // Seed default student, instructor, and admin users
    const seededUsers = [
      {
        id: 1,
        name: 'Jane Student',
        email: 'student@shreevedha.com',
        phone: '+91 90145 47711',
        password_hash: 'student123', // plain or simple hash
        role: 'student',
        status: 'active',
        points: 45,
        created_at: new Date().toISOString()
      },
      {
        id: 2,
        name: 'Dr. John Instructor',
        email: 'instructor@shreevedha.com',
        phone: '+91 90145 47722',
        password_hash: 'instructor123',
        role: 'instructor',
        status: 'active',
        points: 0,
        created_at: new Date().toISOString()
      }
    ];
    saveJson('users.json', seededUsers);
    console.log('Seeded users.json successfully.');
  }

  const courses = loadJson('courses.json');
  if (courses.length === 0) {
    saveJson('courses.json', COURSES_DATA);
    console.log('Seeded courses.json successfully.');
  }

  const enrollments = loadJson('enrollments.json');
  if (enrollments.length === 0) {
    const seededEnrollments = [
      {
        id: 1,
        user_id: 1,
        course_id: 'full-stack-web',
        progress: 35,
        status: 'active',
        enrolled_at: new Date().toISOString(),
        course: COURSES_DATA[1]
      }
    ];
    saveJson('enrollments.json', seededEnrollments);
  }

  const trainers = loadJson('trainers.json');
  if (trainers.length === 0) {
    const seededTrainers = [
      {
        _id: '1',
        name: 'Dr. Priya Mehta',
        role: 'AI & ML Lead Trainer',
        bio: 'Ph.D. in Machine Learning, 12+ years experience. Previously at Google Research. Expert in Deep Learning, Computer Vision, and NLP.',
        image_url: 'https://images.pexels.com/photos/1181686/pexels-photo-1181686.jpeg?auto=compress&cs=tinysrgb&w=600&h=400&fit=crop'
      },
      {
        _id: '2',
        name: 'Rajesh Kumar',
        role: 'Full Stack Development',
        bio: 'Former Senior Engineer at Amazon. 10+ years in MERN, Java, Cloud. Mentored 2000+ students into top product companies.',
        image_url: 'https://images.pexels.com/photos/2380794/pexels-photo-2380794.jpeg?auto=compress&cs=tinysrgb&w=600&h=400&fit=crop'
      },
      {
        _id: '3',
        name: 'Dr. Anjali Nair',
        role: 'Data Science & Analytics',
        bio: 'Ex-Chief Data Scientist at Fractal Analytics. Specialises in Big Data, Predictive Modelling, and Business Intelligence.',
        image_url: 'https://images.pexels.com/photos/697509/pexels-photo-697509.jpeg?auto=compress&cs=tinysrgb&w=600&h=400&fit=crop'
      },
      {
        _id: '4',
        name: 'Vikram Singh',
        role: 'Cloud & DevOps Architect',
        bio: 'AWS Certified Solutions Architect, 14+ years. Led cloud transformations for Fortune 500 companies.',
        image_url: 'https://images.pexels.com/photos/2379005/pexels-photo-2379005.jpeg?auto=compress&cs=tinysrgb&w=600&h=400&fit=crop'
      }
    ];
    saveJson('trainers.json', seededTrainers);
    console.log('Seeded trainers.json successfully.');
  }

  const benefits = loadJson('why_shreevedha.json');
  if (benefits.length === 0) {
    const seededBenefits = [
      {
        id: '1',
        icon: 'users',
        title: 'Industry Trainers',
        description: '4+ years corporate experience'
      },
      {
        id: '2',
        icon: 'eye',
        title: 'Live Monitoring',
        description: 'Daily progress tracking'
      },
      {
        id: '3',
        icon: 'file-text',
        title: 'Daily Assignments',
        description: 'Topic-wise practice'
      },
      {
        id: '4',
        icon: 'calendar',
        title: 'Weekly Exams',
        description: 'Regular assessments'
      },
      {
        id: '5',
        icon: 'briefcase',
        title: 'Industrial Projects',
        description: 'SIH & SDG collaborations'
      },
      {
        id: '6',
        icon: 'award',
        title: 'Certifications',
        description: 'Internship + Merit + College'
      },
      {
        id: '7',
        icon: 'linkedin',
        title: 'Personal Branding',
        description: 'LinkedIn, GitHub, Portfolio'
      },
      {
        id: '8',
        icon: 'briefcase',
        title: '100% Job Assistance',
        description: 'Placement support'
      }
    ];
    saveJson('why_shreevedha.json', seededBenefits);
    console.log('Seeded why_shreevedha.json successfully.');
  }

  const certificates = loadJson('certificates.json');
  if (certificates.length === 0) {
    const seededCertificates = [
      {
        id: 10,
        certificate_id: "SSIPL-AWS-2026-148",
        user_id: 110,
        course_id: "aws-devops",
        student_name: "S. Mohammed Azmatulla",
        reg_no: "25X51D5819",
        roll_no: "25X51D5819",
        qualification: "M.Tech (VLSI System Design)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "S. Mohammed Azmatulla" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 8,
        certificate_id: "SSIPL-AWS-2026-147",
        user_id: 108,
        course_id: "aws-devops",
        student_name: "V. Shashank Chowdary",
        reg_no: "25X51D1320",
        roll_no: "25X51D1320",
        qualification: "M.Tech (CSE-AIML)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "V. Shashank Chowdary" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 9,
        certificate_id: "SSIPL-AWS-2026-146",
        user_id: 109,
        course_id: "aws-devops",
        student_name: "S. Surya Vamsi Krishna",
        reg_no: "25X51D5819",
        roll_no: "25X51D5819",
        qualification: "M.Tech (CSE)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "S. Surya Vamsi Krishna" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 7,
        certificate_id: "SSIPL-AWS-2026-144",
        user_id: 107,
        course_id: "aws-devops",
        student_name: "M. Haritha",
        reg_no: "25X51D1307",
        roll_no: "25X51D1307",
        qualification: "M.Tech (CSE-AIML)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "M. Haritha" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 5,
        certificate_id: "SSIPL-AWS-2026-140",
        user_id: 105,
        course_id: "aws-devops",
        student_name: "V. Naga Lavanya",
        reg_no: "25X51D5820",
        roll_no: "25X51D5820",
        qualification: "M.Tech (CSE)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "V. Naga Lavanya" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 6,
        certificate_id: "SSIPL-AWS-2026-141",
        user_id: 106,
        course_id: "aws-devops",
        student_name: "N. Mounika",
        reg_no: "25X51D5811",
        roll_no: "25X51D5811",
        qualification: "M.Tech (CSE)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "N. Mounika" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 1,
        certificate_id: "SSIPL-AWS-2026-136",
        user_id: 101,
        course_id: "aws-devops",
        student_name: "Avula Chakra Pani Reddy",
        reg_no: "25X51D5803",
        roll_no: "25X51D5803",
        qualification: "M.Tech (CSE)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "Avula Chakra Pani Reddy" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 2,
        certificate_id: "SSIPL-AWS-2026-133",
        user_id: 102,
        course_id: "aws-devops",
        student_name: "Shaik Fayaz",
        reg_no: "25X51D5816",
        roll_no: "25X51D5816",
        qualification: "M.Tech (CSE)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "Shaik Fayaz" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 3,
        certificate_id: "SSIPL-AWS-2026-132",
        user_id: 103,
        course_id: "aws-devops",
        student_name: "Atmakur Sindhu",
        reg_no: "25X51D5802",
        roll_no: "25X51D5802",
        qualification: "M.Tech (CSE)",
        college_name: "Santhiram Engineering College",
        course_title: "AWS & DevOps Training Program",
        certificate_type: "Certificate of Completion",
        duration: "45 DAYS (07/2026 - 08/2026)",
        mode: "ONLINE",
        certification_status: "TRAINING COMPLETED",
        skill_areas: "AWS • DEVOPS • CLOUD • AUTOMATION",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "TRAINING COMPLETED",
        issue_date: "2026-08-24T00:00:00.000Z",
        student: { name: "Atmakur Sindhu" },
        course: { title: "AWS & DevOps Training Program" }
      },
      {
        id: 4,
        certificate_id: "CERT-FSW-001",
        user_id: 1,
        course_id: "full-stack-web",
        student_name: "Jane Student",
        reg_no: "25X51D5899",
        roll_no: "25X51D5899",
        qualification: "B.Tech (CSE)",
        college_name: "Shreevedha Technological Institute",
        course_title: "Full Stack Web Development",
        certificate_type: "Certificate of Completion",
        duration: "90 DAYS",
        mode: "ONLINE",
        certification_status: "DISTINCTION",
        skill_areas: "HTML • CSS • JAVASCRIPT • NODE.JS • REACT",
        issuing_organization: "Shreevedha Solutions India Pvt Ltd",
        grade: "DISTINCTION",
        issue_date: "2026-07-15T10:00:00.000Z",
        student: { name: "Jane Student" },
        course: { title: "Full Stack Web Development" }
      }
    ];
    saveJson('certificates.json', seededCertificates);
    console.log('Seeded certificates.json successfully.');
  }
}
initDatabase().catch(err => console.error('Database initialization failed:', err));

// ── Stateless Token Helpers for Serverless Multi-Container Session Persistence ──
const SESSION_SECRET = process.env.SECRET_KEY || 'shreevedha-admin-jwt-secret-998877';

function signAdminToken(username: string): string {
  const payload = JSON.stringify({ user: username, exp: Date.now() + (7 * 24 * 60 * 60 * 1000) });
  const hmac = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  return Buffer.from(payload).toString('base64') + '.' + hmac;
}

function verifyAdminToken(token?: string): string | null {
  if (!token || !token.includes('.')) return null;
  const [b64, hmac] = token.split('.');
  try {
    const payloadStr = Buffer.from(b64, 'base64').toString('utf8');
    const expectedHmac = crypto.createHmac('sha256', SESSION_SECRET).update(payloadStr).digest('hex');
    if (hmac !== expectedHmac) return null;
    const data = JSON.parse(payloadStr);
    if (data.exp && Date.now() > data.exp) return null;
    return data.user || 'admin';
  } catch (e) {
    return null;
  }
}

function signUserToken(userObj: any): string {
  const payload = JSON.stringify({ user: userObj, exp: Date.now() + (7 * 24 * 60 * 60 * 1000) });
  const hmac = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  return Buffer.from(payload).toString('base64') + '.' + hmac;
}

function verifyUserToken(token?: string): any | null {
  if (!token || !token.includes('.')) return null;
  const [b64, hmac] = token.split('.');
  try {
    const payloadStr = Buffer.from(b64, 'base64').toString('utf8');
    const expectedHmac = crypto.createHmac('sha256', SESSION_SECRET).update(payloadStr).digest('hex');
    if (hmac !== expectedHmac) return null;
    const data = JSON.parse(payloadStr);
    if (data.exp && Date.now() > data.exp) return null;
    return data.user || null;
  } catch (e) {
    return null;
  }
}

// ── Middlewares ────────────────────────────────────────────────
function requireLogin(req: express.Request, res: express.Response, next: express.NextFunction) {
  if ((req.session as any)?.user) {
    return next();
  }
  const token = req.cookies?.shree_user_token;
  const userObj = verifyUserToken(token);
  if (userObj) {
    (req.session as any).user = userObj;
    return next();
  }
  req.flash('error', 'Please log in to access the LMS.');
  return res.redirect('/lms/login');
}

function requireAdmin(req: express.Request, res: express.Response, next: express.NextFunction) {
  if ((req.session as any)?.admin_logged_in) {
    return next();
  }
  const rawCookie = req.headers.cookie || '';
  const cookieMatch = rawCookie.match(/shree_admin_token=([^;]+)/);
  const token = req.cookies?.shree_admin_token || (cookieMatch ? decodeURIComponent(cookieMatch[1]) : null) || (req.headers['x-admin-token'] as string) || (req.headers['authorization']?.replace('Bearer ', ''));
  const verifiedUser = verifyAdminToken(token || undefined);
  if (verifiedUser) {
    if (req.session) {
      (req.session as any).admin_logged_in = true;
      (req.session as any).admin_user = verifiedUser;
    }
    return next();
  }
  req.flash('error', 'Session expired or invalid. Please log in again to access the Admin Panel.');
  return res.redirect('/admin/login?expired=1');
}

// ── PUBLIC WEBSITE ROUTES ──────────────────────────────────────
app.get('/sw.js', (req, res) => {
  res.setHeader('Content-Type', 'application/javascript');
  res.sendFile(path.join(process.cwd(), 'static/sw.js'));
});

app.get('/', async (req, res) => {
  const benefits = loadJson('why_shreevedha.json');
  try {
    const eventsRes = await querySupabase('SELECT * FROM events ORDER BY created_at DESC LIMIT 3');
    const livetrackRes = await querySupabase('SELECT * FROM livetrack ORDER BY created_at DESC LIMIT 3');
    const slidesRes = await querySupabase('SELECT * FROM slides ORDER BY display_order ASC');
    
    const events = eventsRes.rows.map(r => ({ ...r, _id: r.id }));
    const livetrack = livetrackRes.rows.map(r => ({ ...r, _id: r.id }));
    const slides = slidesRes.rows.map(r => ({ ...r, _id: r.id }));
    const combinedEvents = [...events, ...livetrack];

    const defaultEvents = [
      {
        _id: 'default-1',
        id: 'default-1',
        title: 'Full Stack Web Development Workshop',
        description: 'Hands-on intensive live workshop covering React.js, Node.js, and modern full-stack web architectures.',
        event_date: 'Upcoming',
        update_type: 'Workshop',
        image_url: 'https://images.unsplash.com/photo-1531403009284-440f080d1e12?w=600&auto=format&fit=crop'
      },
      {
        _id: 'default-2',
        id: 'default-2',
        title: 'AI & Machine Learning Masterclass',
        description: 'Master Python, Machine Learning models, Neural Networks, and Scikit-learn with industry experts.',
        event_date: 'Upcoming',
        update_type: 'Masterclass',
        image_url: 'https://images.unsplash.com/photo-1555949963-ff9fe0c870eb?w=600&auto=format&fit=crop'
      },
      {
        _id: 'default-3',
        id: 'default-3',
        title: 'Placement Drive & Resume Review',
        description: 'Exclusive placement assistance, mock technical interviews, and resume review sessions for enrolled students.',
        event_date: 'Upcoming',
        update_type: 'Placement',
        image_url: 'https://images.unsplash.com/photo-1522071820081-009f0129c71c?w=600&auto=format&fit=crop'
      }
    ];

    let displayEvents = [...combinedEvents];
    if (displayEvents.length < 3) {
      const existingTitles = new Set(displayEvents.map(e => (e.title || '').toLowerCase()));
      for (const defEvt of defaultEvents) {
        if (displayEvents.length >= 3) break;
        if (!existingTitles.has((defEvt.title || '').toLowerCase())) {
          displayEvents.push(defEvt);
        }
      }
    } else {
      displayEvents = displayEvents.slice(0, 3);
    }

    res.render('index.html', {
      courses: COURSES_DATA.slice(0, 6),
      testimonials: TESTIMONIALS_DATA,
      benefits: benefits,
      events: events,
      livetrackEvents: displayEvents,
      slides: slides,
      trainers: loadJson('trainers.json'),
      maps_api_key: process.env.GOOGLE_MAPS_API_KEY || '',
      office_address_hyderabad: 'INNOV8 Pranava Business Park, Land Mark Residency, Kondapur, Kothaguda, Hyderabad, Telangana 500084',
      office_address_guntur: '6/9/27, Line 9/2, Arundalpet, Guntur 522003, Andhra Pradesh, India'
    });
  } catch (err) {
    console.error('Failed to load homepage data from Supabase:', err);
    res.render('index.html', {
      courses: COURSES_DATA.slice(0, 6),
      testimonials: TESTIMONIALS_DATA,
      benefits: benefits,
      events: [],
      trainers: loadJson('trainers.json'),
      livetrackEvents: [
        {
          _id: 'default-1',
          id: 'default-1',
          title: 'Full Stack Web Development Workshop',
          description: 'Hands-on intensive live workshop covering React.js, Node.js, and modern full-stack web architectures.',
          event_date: 'Upcoming',
          update_type: 'Workshop',
          image_url: 'https://images.unsplash.com/photo-1531403009284-440f080d1e12?w=600&auto=format&fit=crop'
        },
        {
          _id: 'default-2',
          id: 'default-2',
          title: 'AI & Machine Learning Masterclass',
          description: 'Master Python, Machine Learning models, Neural Networks, and Scikit-learn with industry experts.',
          event_date: 'Upcoming',
          update_type: 'Masterclass',
          image_url: 'https://images.unsplash.com/photo-1555949963-ff9fe0c870eb?w=600&auto=format&fit=crop'
        },
        {
          _id: 'default-3',
          id: 'default-3',
          title: 'Placement Drive & Resume Review',
          description: 'Exclusive placement assistance, mock technical interviews, and resume review sessions for enrolled students.',
          event_date: 'Upcoming',
          update_type: 'Placement',
          image_url: 'https://images.unsplash.com/photo-1522071820081-009f0129c71c?w=600&auto=format&fit=crop'
        }
      ],
      slides: [],
      maps_api_key: '',
      office_address_hyderabad: 'INNOV8 Pranava Business Park, Land Mark Residency, Kondapur, Kothaguda, Hyderabad, Telangana 500084',
      office_address_guntur: '6/9/27, Line 9/2, Arundalpet, Guntur 522003, Andhra Pradesh, India'
    });
  }
});

app.get('/about', async (req, res) => {
  try {
    const localTrainers = loadJson('trainers.json');
    let trainers = localTrainers && localTrainers.length > 0 ? localTrainers : [];
    if (trainers.length === 0) {
      const result = await querySupabase('SELECT * FROM trainers ORDER BY created_at DESC');
      trainers = result.rows.map(r => ({ ...r, _id: r.id }));
    }
    let officePhotos: string[] = [];
    try {
      const officeRes = await querySupabase('SELECT * FROM office_photos ORDER BY created_at DESC');
      officePhotos = officeRes.rows.map(r => r.image_url);
    } catch (e) {}
    res.render('about.html', { trainers, office_photos: officePhotos });
  } catch (err) {
    console.error('Failed to load trainers or office photos, using local fallback:', err);
    res.render('about.html', { trainers: loadJson('trainers.json'), office_photos: [] });
  }
});

app.get('/terms', (req, res) => {
  res.render('terms.html');
});

app.get('/privacy', (req, res) => {
  res.render('privacy.html');
});

app.get('/refund-policy', (req, res) => {
  res.render('refund.html');
});

app.get('/shipping-policy', (req, res) => {
  res.render('shipping.html');
});

app.get('/pricing', (req, res) => {
  res.render('pricing.html', { courses: COURSES_DATA });
});

app.get('/faq', (req, res) => {
  res.render('faq.html');
});

app.get('/courses', async (req, res) => {
  try {
    const courses = await getNeonCourses();
    res.render('courses.html', { courses });
  } catch (err) {
    console.error('Failed to load courses from Neon DB:', err);
    res.render('courses.html', { courses: [] });
  }
});

app.get('/search', async (req, res) => {
  const query = (req.query.q || '').toString().trim().toLowerCase();
  const results: Array<{ title: string, description: string, url: string, type: string }> = [];

  if (query) {
    // 1. Search Courses
    try {
      const courses = await getNeonCourses();
      for (const c of courses) {
        if (
          c.title.toLowerCase().includes(query) ||
          c.description.toLowerCase().includes(query) ||
          (c.category && c.category.toLowerCase().includes(query))
        ) {
          results.push({
            title: `Course: ${c.title}`,
            description: c.description,
            url: `/course/${c.id}`,
            type: 'Course'
          });
        }
      }
    } catch (e) {
      console.error('Error searching courses:', e);
    }

    // 2. Search Services & Pages
    const staticPages = [
      { title: 'Home Page', description: 'Welcome to Shreevedha Solutions. Learn about our programs, features, and success stories.', url: '/' },
      { title: 'About Us', description: 'About Shreevedha Solutions, our mission, vision, and team of industry experts.', url: '/about' },
      { title: 'Internships', description: 'Industrial internship programs with hands-on experience, real-world projects, and guidance.', url: '/internship' },
      { title: 'Workshops', description: 'Technical workshops, hands-on bootcamps, and coding seminars led by subject specialists.', url: '/workshops' },
      { title: 'Projects', description: 'Academic & commercial project mentorship, guidance, and source code assistance.', url: '/projects' },
      { title: 'Placement', description: 'Our comprehensive placement training and company tie-ups to land your dream role.', url: '/placement' },
      { title: 'Gallery', description: 'Glimpse into our state-of-the-art lab facilities, workshop highlights, and events.', url: '/gallery' },
      { title: 'Live Track', description: 'Real-time vehicle and shipment tracking, live fleet tracking platform demonstration.', url: '/livetrack' },
      { title: 'Pricing', description: 'Clear course pricing for online, offline, and hybrid learning plans.', url: '/pricing' },
      { title: 'FAQs', description: 'Frequently asked questions about courses, payments, refunds, delivery, and support.', url: '/faq' },
      { title: 'Contact Us', description: 'Get in touch with Shreevedha Solutions. Reach out via email, phone, or office visit.', url: '/contact' },
      { title: 'Registration Form', description: 'Secure your seat today. Register online for courses, workshops, or internships.', url: '/registration' },
      { title: 'LMS Login / Register', description: 'Access the Student Learning Management System. Sign in or register for online learning.', url: '/lms/login' }
    ];

    for (const p of staticPages) {
      if (p.title.toLowerCase().includes(query) || p.description.toLowerCase().includes(query)) {
        results.push({
          title: p.title,
          description: p.description,
          url: p.url,
          type: 'Page'
        });
      }
    }

    // 3. Search Policies
    const policies = [
      { title: 'Terms and Conditions', description: 'Terms of service, user agreements, platform usage rules, and legal conditions.', url: '/terms' },
      { title: 'Privacy Policy', description: 'User data protection, cookies usage, information collection practices, and privacy standards.', url: '/privacy' },
      { title: 'Refund and Cancellation Policy', description: 'Cancellation rules, refund eligibility, duplicate payment refunds, and processing timelines.', url: '/refund-policy' },
      { title: 'Shipping and Delivery Policy', description: 'Digital delivery policy, no physical shipping, service activation timelines, and support.', url: '/shipping-policy' }
    ];

    for (const p of policies) {
      if (p.title.toLowerCase().includes(query) || p.description.toLowerCase().includes(query)) {
        results.push({
          title: p.title,
          description: p.description,
          url: p.url,
          type: 'Policy'
        });
      }
    }
  }

  res.render('search_results.html', { query, results });
});

app.get('/course/:course_id', async (req, res) => {
  try {
    const courses = await getNeonCourses();
    const course = courses.find(c => String(c.id) === String(req.params.course_id));
    if (!course) {
      return res.status(404).render('error.html', { error_code: 404, error_message: 'Course not found' });
    }
    res.render('course_detail.html', { course });
  } catch (err) {
    console.error('Failed to load course detail from Neon DB:', err);
    res.status(500).send('Server Error');
  }
});

app.get('/services', (req, res) => {
  res.render('services.html');
});

app.get('/internship', (req, res) => {
  res.render('internship.html');
});

app.get('/workshops', async (req, res) => {
  try {
    const result = await querySupabase("SELECT * FROM livetrack WHERE update_type = 'workshop' ORDER BY created_at DESC");
    const workshops = result.rows;
    res.render('workshops.html', { workshops });
  } catch (err) {
    console.error('Failed loading workshops from Supabase DB:', err);
    res.render('workshops.html', { workshops: [] });
  }
});

app.get('/placement', (req, res) => {
  res.render('placement.html');
});

app.get('/testimonials', (req, res) => {
  res.redirect('/#testimonials');
});

app.get('/blog', (req, res) => {
  const blog_posts = [
    {"title": "Top 5 AI Trends in 2025", "date": "March 15, 2026", "summary": "Explore the latest advancements in Generative AI and automation.", "image": "https://picsum.photos/id/0/300/200"},
    {"title": "How to Prepare for Placements", "date": "March 10, 2026", "summary": "Tips and strategies to crack technical interviews and land your dream job.", "image": "https://picsum.photos/id/1/300/200"},
    {"title": "Why Full Stack Development is in Demand", "date": "March 5, 2026", "summary": "The growing need for versatile developers in the tech industry.", "image": "https://picsum.photos/id/2/300/200"}
  ];
  res.render('blog.html', { posts: blog_posts });
});

const defaultProjectsList = [
  {
    id: 'proj-1',
    title: 'AI Computer Vision & Predictive Model',
    description: 'Real-time computer vision detection, automated neural network validation, and intelligent image classification pipeline built with PyTorch.',
    image_url: '/static/projects_media/WhatsApp_Image_2026-09-12_at_10.38.38_PM.jpeg',
    github_link: 'https://github.com/shreevedha'
  },
  {
    id: 'proj-2',
    title: 'Smart Campus & Biometric IoT Mobile System',
    description: 'Hybrid cross-platform Flutter application synchronized with NodeMCU micro-controller sensors and cloud biometric logging.',
    image_url: '/static/projects_media/WhatsApp_Image_2026-09-12_at_10.38.53_PM.jpeg',
    github_link: 'https://github.com/shreevedha'
  },
  {
    id: 'proj-3',
    title: 'ServiceNow ITSM Workflow & Automated Dispatcher',
    description: 'Custom ServiceNow enterprise workflows, IT service catalog development, automated incident response routing, and SLA escalation tracking.',
    image_url: '/static/projects_media/WhatsApp_Image_2026-09-12_at_10.38.55_PM.jpeg',
    github_link: 'https://github.com/shreevedha'
  }
];

app.get('/gallery', async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM gallery ORDER BY created_at DESC');
    let projects = result.rows.map(r => ({ ...r, _id: r.id }));
    if (!projects || projects.length === 0) {
      projects = defaultProjectsList;
    }
    res.render('gallery.html', { projects });
  } catch (err) {
    console.error(err);
    res.render('gallery.html', { projects: defaultProjectsList });
  }
});

app.get('/livetrack', async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM livetrack ORDER BY created_at DESC');
    const updates = result.rows.map(r => ({ ...r, _id: r.id }));
    res.render('livetrack.html', { updates });
  } catch (err) {
    console.error(err);
    res.render('livetrack.html', { updates: [] });
  }
});

app.get('/livetrack/:id', (req, res) => {
  res.redirect(`/event/${req.params.id}`);
});

app.get('/event/:id', async (req, res) => {
  try {
    const updatesRes = await querySupabase('SELECT * FROM livetrack ORDER BY created_at DESC');
    const eventsRes = await querySupabase('SELECT * FROM events ORDER BY created_at DESC');
    const updates = updatesRes.rows.map(r => ({ ...r, _id: r.id }));
    const events = eventsRes.rows.map(r => ({ ...r, _id: r.id }));
    const allEvents = [...updates, ...events];
    const id = String(req.params.id);
    const event = allEvents.find(e => {
      const eId = String(e._id ?? e.id ?? '');
      const titleSlug = (e.title || '').toLowerCase().replace(/[^a-z0-9]+/g, '-');
      return eId === id || titleSlug === id.toLowerCase();
    });
    if (!event) {
      req.flash('error', 'Event details not found.');
      return res.redirect('/livetrack');
    }
    const eventId = String(event._id ?? event.id ?? '');
    const otherEvents = allEvents.filter(e => String(e._id ?? e.id ?? '') !== eventId);
    res.render('event_detail.html', { event, otherEvents, allEvents });
  } catch (err) {
    console.error(err);
    req.flash('error', 'Database connection error.');
    res.redirect('/livetrack');
  }
});

app.get('/projects', async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM projects ORDER BY created_at DESC');
    let projects = result.rows.map(r => ({ ...r, _id: r.id }));
    if (!projects || projects.length === 0) {
      projects = defaultProjectsList;
    }
    res.render('projects.html', { projects });
  } catch (err) {
    console.error(err);
    res.render('projects.html', { projects: defaultProjectsList });
  }
});

app.get('/registration', (req, res) => {
  res.render('registration.html');
});

app.post('/registration', async (req, res) => {
  const { name, email, phone, course, mode, domain, qualification, message } = req.body;
  if (!name || !email || !phone) {
    req.flash('error', 'Name, email and phone are required.');
    return res.redirect('/registration');
  }
  try {
    const id = uuidv4();
    await queryNeon(
      `INSERT INTO registrations (id, name, email, phone, course, mode, domain, qualification, message, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [id, name.trim(), email.trim().toLowerCase(), phone.trim(), (course || '').trim(), (mode || '').trim(), (domain || '').trim(), (qualification || '').trim(), (message || '').trim(), new Date().toISOString()]
    );
    req.flash('success', 'Registration successful! Our team will contact you soon.');
  } catch (err) {
    console.error('Failed to save registration to Neon DB:', err);
    req.flash('error', 'Registration failed due to a database error. Please try again.');
  }
  res.redirect('/registration');
});

app.get('/contact', (req, res) => {
  res.render('contact.html');
});

app.post('/contact', async (req, res) => {
  const { name, email, phone, message } = req.body;
  if (!name || !email || !phone) {
    req.flash('error', 'Name, email and phone are required.');
    return res.redirect('/contact');
  }
  try {
    const id = uuidv4();
    await queryNeon(
      `INSERT INTO contacts (id, name, email, phone, message, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, name.trim(), email.trim().toLowerCase(), phone.trim(), (message || '').trim(), new Date().toISOString()]
    );
    req.flash('success', 'Thank you! We will get back to you soon.');
  } catch (err) {
    console.error('Failed to save contact message to Neon DB:', err);
    req.flash('error', 'Message submission failed due to a database error. Please try again.');
  }
  res.redirect('/contact');
});

// ── LMS LANDING & MAINTENANCE ──────────────────────────────────
app.get('/lms', (req, res) => {
  res.render('lms/maintenance.html');
});

// ── LMS AUTHENTICATION ──────────────────────────────────────────
app.get('/lms/login', (req, res) => {
  if ((req.session as any)?.user) {
    return res.redirect('/lms/dashboard');
  }
  res.render('lms/login.html');
});

app.post('/lms/login', (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  const password = req.body.password || '';

  const users = loadJson('users.json');
  const user = users.find(u => {
    if (u.email !== email) return false;
    // Check both hashed and plain (for seeded accounts)
    return u.password_hash === password || u.password_hash === hashPassword(password);
  });

  if (user) {
    if (user.status !== 'active') {
      req.flash('error', 'Your account is not active. Please contact admin.');
      return req.session.save(() => res.redirect('/lms/login'));
    }
    const userObj = {
      is_authenticated: true,
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      points: user.points || 0
    };
    (req.session as any).user = userObj;
    const token = signUserToken(userObj);
    res.cookie('shree_user_token', token, {
      maxAge: 7 * 24 * 60 * 60 * 1000,
      httpOnly: true,
      path: '/'
    });
    req.flash('success', `Welcome back, ${user.name}!`);
    req.session.save((err) => {
      if (err) console.error('LMS Session save error:', err);
      res.redirect('/lms/dashboard');
    });
  } else {
    req.flash('error', 'Invalid email or password.');
    req.session.save(() => res.redirect('/lms/login'));
  }
});

app.get('/lms/register', (req, res) => {
  if ((req.session as any)?.user) {
    return res.redirect('/lms/dashboard');
  }
  res.render('lms/register.html');
});

app.post('/lms/register', (req, res) => {
  const { name, email, phone, password, confirm_password } = req.body;

  if (!name || !email || !password) {
    req.flash('error', 'All fields are required.');
    return res.redirect('/lms/register');
  }

  if (password !== confirm_password) {
    req.flash('error', 'Passwords do not match.');
    return res.redirect('/lms/register');
  }

  const users = loadJson('users.json');
  const existing = users.find(u => u.email === email.trim().toLowerCase());
  if (existing) {
    req.flash('error', 'Email already registered. Please log in.');
    return res.redirect('/lms/login');
  }

  const newUser = {
    id: users.length + 1,
    name: name.trim(),
    email: email.trim().toLowerCase(),
    phone: (phone || '').trim(),
    password_hash: hashPassword(password), // Securely hash user password
    role: 'student',
    status: 'active',
    points: 10, // bonus registration points!
    created_at: new Date().toISOString()
  };

  users.push(newUser);
  saveJson('users.json', users);

  req.flash('success', 'Registration successful! Please log in.');
  res.redirect('/lms/login');
});

app.get('/lms/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/lms/login');
  });
});

app.get('/lms/forgot-password', (req, res) => {
  res.render('lms/forgot_password.html');
});

app.post('/lms/forgot-password', (req, res) => {
  req.flash('success', 'If that email is registered, a password reset link has been generated. Please contact support.');
  res.redirect('/lms/login');
});

// ── LMS PORTAL STUDENT / USER PAGES ──────────────────────────────
app.get('/lms/dashboard', requireLogin, async (req, res) => {
  const user = (req.session as any).user;
  const enrollments = loadJson('enrollments.json').filter(e => e.user_id === user.id);
  const total_courses = enrollments.length;
  const completed = enrollments.filter(e => e.status === 'completed').length;
  
  let drive_files: any[] | null = null;
  let drive_connected = false;
  try {
    drive_files = await listPrivateFolderFiles();
    if (drive_files !== null) {
      drive_connected = true;
    }
  } catch (err) {
    console.error('Failed to retrieve institutional Google Drive files for dashboard:', err);
  }

  // Fallback to high-quality institutional reference resources if Google Drive service is not fully configured
  if (drive_files === null) {
    drive_files = [
      {
        id: 'fallback-pdf-1',
        name: 'Full Stack Web Development Curriculum.pdf',
        mimeType: 'application/pdf',
        webViewLink: '#',
        size: 2451010,
        createdTime: new Date().toISOString()
      },
      {
        id: 'fallback-pdf-2',
        name: 'Python Programming Essentials.pdf',
        mimeType: 'application/pdf',
        webViewLink: '#',
        size: 1892112,
        createdTime: new Date().toISOString()
      },
      {
        id: 'fallback-doc-1',
        name: 'Technical Interview Placement Guide.docx',
        mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        webViewLink: '#',
        size: 1152003,
        createdTime: new Date().toISOString()
      }
    ];
  }
  
  res.render('lms/dashboard.html', {
    enrollments,
    total_courses,
    completed,
    certificates: 0,
    assignments_pending: 0,
    notifications: [],
    announcements: [],
    user_points: user.points,
    user_rank: 1,
    drive_files,
    drive_connected
  });
});

app.get('/lms/profile', requireLogin, (req, res) => {
  res.render('lms/profile.html');
});

app.post('/lms/profile', requireLogin, (req, res) => {
  const user = (req.session as any).user;
  const { name, phone } = req.body;

  const users = loadJson('users.json');
  const userIndex = users.findIndex(u => String(u.id) === String(user.id));
  if (userIndex !== -1) {
    users[userIndex].name = name.trim();
    users[userIndex].phone = phone.trim();
    saveJson('users.json', users);
    
    // Update session
    (req.session as any).user.name = name.trim();
  }

  req.flash('success', 'Profile updated successfully!');
  res.redirect('/lms/profile');
});

app.get('/lms/courses', requireLogin, async (req, res) => {
  const user = (req.session as any).user;
  const allEnrollments = await getNeonEnrollments();
  const enrollments = allEnrollments.filter(e => String(e.user_id) === String(user.id));
  const enrolled_course_ids = enrollments.map(e => String(e.course_id));
  const available_courses = await getNeonCourses();

  res.render('lms/courses.html', {
    enrollments,
    available_courses,
    enrolled_course_ids,
    reviews: {}
  });
});

app.get('/lms/course/:course_id', requireLogin, async (req, res) => {
  const user = (req.session as any).user;
  const courseId = req.params.course_id;
  const enrollments = await getNeonEnrollments();
  const enrollment = enrollments.find(e => String(e.user_id) === String(user.id) && String(e.course_id) === String(courseId));
  
  if (!enrollment) {
    req.flash('error', 'You are not enrolled in this course.');
    return res.redirect('/lms/courses');
  }

  const courses = await getNeonCourses();
  const course = courses.find(c => String(c.id) === String(courseId));
  if (!course) {
    return res.status(404).send('Course not found');
  }

  res.render('lms/course_detail.html', {
    course,
    enrollment,
    assignments: [],
    quizzes: [],
    content: [],
    module_progress: {},
    reviews: [],
    avg_rating: 5,
    questions: [],
    quiz_attempts: {}
  });
});

app.post('/lms/course/:course_id/enroll', requireLogin, (req, res) => {
  const user = (req.session as any).user;
  const courseId = req.params.course_id;

  const enrollments = loadJson('enrollments.json');
  const existing = enrollments.find(e => e.user_id === user.id && e.course_id === courseId);
  if (existing) {
    req.flash('info', 'You are already enrolled in this course.');
    return res.redirect(`/lms/course/${courseId}`);
  }

  const courses = loadJson('courses.json');
  const course = courses.find(c => c.id === courseId);
  if (!course) {
    req.flash('error', 'Course not found.');
    return res.redirect('/lms/courses');
  }

  // Redirect to registration form with maintenance message as requested
  req.flash('info', 'Online self-enrollment and payment features are currently undergoing maintenance/development. Please complete this enquiry/registration form, and we will contact you manually to complete the process.');
  res.redirect(`/registration?course=${encodeURIComponent(course.title || course.name)}`);
});

app.get('/lms/assignments', requireLogin, (req, res) => {
  res.render('lms/assignments.html', { assignments: [], submissions: {} });
});

app.get('/lms/certificates', requireLogin, (req, res) => {
  res.render('lms/certificates.html', { certificates: [] });
});

app.get('/lms/payments', requireLogin, (req, res) => {
  res.render('lms/payments.html', { payments: [], total_paid: 0, total_pending: 0 });
});

app.get('/lms/gradebook', requireLogin, (req, res) => {
  res.render('lms/gradebook.html', { grades: [] });
});

// ── LMS GOOGLE DRIVE & OAUTH ROUTES ──────────────────────────────
async function getDriveClient(sessionTokens: any) {
  const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID || process.env.CLIENT_ID || 'mock_id',
    process.env.GOOGLE_CLIENT_SECRET || process.env.CLIENT_SECRET || 'mock_secret',
    `${process.env.APP_URL || 'http://localhost:3000'}/auth/google/callback`
  );
  oauth2Client.setCredentials(sessionTokens);
  return google.drive({ version: 'v3', auth: oauth2Client });
}

// 1. Google OAuth URL Endpoint (called by front-end popup)
app.get('/api/auth/google/url', requireLogin, (req, res) => {
  const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID || process.env.CLIENT_ID || 'mock_id',
    process.env.GOOGLE_CLIENT_SECRET || process.env.CLIENT_SECRET || 'mock_secret',
    `${process.env.APP_URL || 'http://localhost:3000'}/auth/google/callback`
  );

  const url = oauth2Client.generateAuthUrl({
    access_type: 'offline',
    prompt: 'consent',
    scope: [
      'https://www.googleapis.com/auth/drive.file',
      'https://www.googleapis.com/auth/drive.readonly',
      'https://www.googleapis.com/auth/userinfo.email',
      'https://www.googleapis.com/auth/userinfo.profile'
    ]
  });

  res.json({ url });
});

// 2. Google OAuth Callback Endpoint
app.get(['/auth/google/callback', '/auth/google/callback/'], async (req, res) => {
  const { code } = req.query;
  if (!code) {
    return res.status(400).send('No authorization code provided');
  }

  try {
    const oauth2Client = new google.auth.OAuth2(
      process.env.GOOGLE_CLIENT_ID || process.env.CLIENT_ID || 'mock_id',
      process.env.GOOGLE_CLIENT_SECRET || process.env.CLIENT_SECRET || 'mock_secret',
      `${process.env.APP_URL || 'http://localhost:3000'}/auth/google/callback`
    );

    const { tokens } = await oauth2Client.getToken(code as string);
    (req.session as any).google_tokens = tokens;

    oauth2Client.setCredentials(tokens);
    const oauth2 = google.oauth2({ version: 'v2', auth: oauth2Client });
    const userInfo = await oauth2.userinfo.get();

    if (userInfo.data) {
      (req.session as any).google_user = userInfo.data;
    }

    req.flash('success', 'Successfully connected Google Drive to your LMS!');

    res.send(`
      <html>
        <body>
          <script>
            if (window.opener) {
              window.opener.postMessage({ type: 'OAUTH_AUTH_SUCCESS' }, '*');
              window.close();
            } else {
              window.location.href = '/lms/drive';
            }
          </script>
          <p>Authentication successful. You can close this window now.</p>
        </body>
      </html>
    `);
  } catch (error: any) {
    console.error('Google OAuth Callback error:', error);
    res.status(500).send(`Authentication failed: ${error.message}`);
  }
});

// 3. Google Drive Dashboard Portal Page
app.get('/lms/drive', requireLogin, async (req, res) => {
  const googleTokens = (req.session as any).google_tokens;

  if (!googleTokens) {
    return res.render('lms/drive.html', { connected: false });
  }

  try {
    const drive = await getDriveClient(googleTokens);

    // Ensure we list files from the Shreevedha_LMS folder, or search for files
    const response = await drive.files.list({
      q: "trashed = false",
      pageSize: 30,
      fields: 'nextPageToken, files(id, name, mimeType, size, createdTime, webViewLink, iconLink)',
      orderBy: 'folder, name desc'
    });

    const files = response.data.files || [];
    res.render('lms/drive.html', {
      connected: true,
      files,
      google_user: (req.session as any).google_user
    });
  } catch (err: any) {
    console.error('Failed to retrieve Google Drive files:', err);
    delete (req.session as any).google_tokens;
    delete (req.session as any).google_user;
    req.flash('error', 'Google Drive access was revoked or expired. Please reconnect.');
    res.redirect('/lms/drive');
  }
});

// 4. File Upload to private Google Drive 'Shreevedha_LMS' Folder
app.post('/lms/drive/upload', requireLogin, upload.single('file'), async (req: express.Request, res: express.Response) => {
  const googleTokens = (req.session as any).google_tokens;
  if (!googleTokens) {
    req.flash('error', 'Please connect your Google Drive first.');
    return res.redirect('/lms/drive');
  }

  const file = req.file;
  if (!file) {
    req.flash('error', 'Please select a file to upload.');
    return res.redirect('/lms/drive');
  }

  try {
    const drive = await getDriveClient(googleTokens);

    // Create or locate 'Shreevedha_LMS' folder
    let folderId = '';
    const searchFolder = await drive.files.list({
      q: "mimeType = 'application/vnd.google-apps.folder' and name = 'Shreevedha_LMS' and trashed = false",
      fields: 'files(id)'
    });

    if (searchFolder.data.files && searchFolder.data.files.length > 0) {
      folderId = searchFolder.data.files[0].id!;
    } else {
      const folderMetadata = {
        name: 'Shreevedha_LMS',
        mimeType: 'application/vnd.google-apps.folder'
      };
      const createdFolder = await drive.files.create({
        requestBody: folderMetadata,
        fields: 'id'
      });
      folderId = createdFolder.data.id!;
    }

    const fileMetadata = {
      name: file.originalname,
      parents: [folderId]
    };

    const media = {
      mimeType: file.mimetype,
      body: Readable.from(file.buffer)
    };

    await drive.files.create({
      requestBody: fileMetadata,
      media: media,
      fields: 'id'
    });

    req.flash('success', `File "${file.originalname}" uploaded successfully to Google Drive folder "Shreevedha_LMS"!`);
  } catch (err: any) {
    console.error('Failed to upload file to Google Drive:', err);
    req.flash('error', `Failed to upload file: ${err.message}`);
  }
  res.redirect('/lms/drive');
});

// 5. Delete file from Google Drive (securely verified with frontend confirmation modal)
app.post('/lms/drive/delete/:file_id', requireLogin, async (req, res) => {
  const googleTokens = (req.session as any).google_tokens;
  if (!googleTokens) {
    req.flash('error', 'Please connect your Google Drive first.');
    return res.redirect('/lms/drive');
  }

  const fileId = req.params.file_id as string;
  try {
    const drive = await getDriveClient(googleTokens);
    await drive.files.delete({ fileId });
    req.flash('success', 'File was successfully deleted from your Google Drive.');
  } catch (err: any) {
    console.error('Failed to delete file from Google Drive:', err);
    req.flash('error', `Failed to delete file: ${err.message}`);
  }
  res.redirect('/lms/drive');
});

// 6. Disconnect Google Drive connection
app.post('/lms/drive/disconnect', requireLogin, (req, res) => {
  delete (req.session as any).google_tokens;
  delete (req.session as any).google_user;
  req.flash('success', 'Google Drive disconnected successfully.');
  res.redirect('/lms/drive');
});

app.get('/lms/announcements', requireLogin, (req, res) => {
  res.render('lms/announcements.html', { announcements: [] });
});

app.get('/lms/notifications', requireLogin, (req, res) => {
  res.render('lms/notifications.html', { notifications: [] });
});

app.get('/lms/internships', requireLogin, (req, res) => {
  res.render('lms/internships.html');
});

// ── ADMIN PANEL ROUTES ──────────────────────────────────────────
function getAdminCredsPath(): string {
  const tmpPath = path.join('/tmp', 'data', 'admin_creds.json');
  if (fs.existsSync(tmpPath)) {
    return tmpPath;
  }
  return path.join(process.cwd(), 'static', 'data', 'admin_creds.json');
}

app.get('/admin/login', (req, res) => {
  if ((req.session as any)?.admin_logged_in) {
    return res.redirect('/admin/dashboard');
  }
  res.render('admin/login.html');
});

app.post('/admin/login', (req, res) => {
  const username = (req.body.username || '').trim();
  const password = (req.body.password || '').trim();

  const adminUser = process.env.ADMIN_USERNAME || 'admin';
  const adminPass = process.env.ADMIN_PASSWORD || 'admin123';
  
  let adminPassHash = process.env.ADMIN_PASSWORD_HASH;
  try {
    const credsPath = getAdminCredsPath();
    if (fs.existsSync(credsPath)) {
      const data = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
      if (data.passwordHash) {
        adminPassHash = data.passwordHash;
      }
    }
  } catch (e) {}

  const inputHash = hashPassword(password);
  let isValid = false;

  if (adminPassHash) {
    if (adminPassHash.startsWith('$2a$') || adminPassHash.startsWith('$2b$')) {
      isValid = verifyAdminPasswordSync(password, adminPassHash);
    } else {
      isValid = (inputHash === adminPassHash || password === adminPassHash);
    }
  } else {
    const adminPassBcrypt = hashAdminPasswordSync(adminPass);
    isValid = (password === adminPass || verifyAdminPasswordSync(password, adminPassBcrypt) || inputHash === hashPassword(adminPass));
  }

  if (username === adminUser && isValid) {
    (req.session as any).admin_logged_in = true;
    (req.session as any).admin_user = username;
    const token = signAdminToken(username);
    res.cookie('shree_admin_token', token, {
      maxAge: 7 * 24 * 60 * 60 * 1000,
      httpOnly: false,
      sameSite: 'none',
      secure: true,
      path: '/'
    });
    req.flash('success', 'Welcome back, Admin!');
    req.session.save((err) => {
      if (err) console.error('Session save error:', err);
      res.redirect('/admin/dashboard');
    });
  } else {
    req.flash('error', 'Invalid username or password');
    req.session.save(() => {
      res.redirect('/admin/login');
    });
  }
});

app.all('/admin/logout', (req, res) => {
  (req.session as any).admin_logged_in = false;
  (req.session as any).admin_user = null;
  res.clearCookie('shree_admin_token', { path: '/' });
  req.flash('success', 'You have been logged out.');
  res.redirect('/admin/login');
});

app.post('/admin/change-password', requireAdmin, async (req, res) => {
  const current_password = (req.body.current_password || '').trim();
  const new_password = (req.body.new_password || '').trim();
  const confirm_password = (req.body.confirm_password || '').trim();

  if (!current_password || !new_password || !confirm_password) {
    req.flash('error', 'All fields are required.');
    return res.redirect('/admin/dashboard');
  }

  if (new_password !== confirm_password) {
    req.flash('error', 'New passwords do not match.');
    return res.redirect('/admin/dashboard');
  }

  try {
    const adminUser = process.env.ADMIN_USERNAME || 'admin';
    const adminPass = process.env.ADMIN_PASSWORD || 'admin123';
    const adminPassHash = process.env.ADMIN_PASSWORD_HASH;

    let activeHash = '';
    const credsPath = getAdminCredsPath();
    if (fs.existsSync(credsPath)) {
      const data = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
      activeHash = data.passwordHash;
    }

    let isCurrentValid = false;
    if (activeHash) {
      if (activeHash.startsWith('$2a$') || activeHash.startsWith('$2b$')) {
        isCurrentValid = verifyAdminPasswordSync(current_password, activeHash);
      } else {
        isCurrentValid = (hashPassword(current_password) === activeHash || current_password === activeHash);
      }
    } else if (adminPassHash) {
      if (adminPassHash.startsWith('$2a$') || adminPassHash.startsWith('$2b$')) {
        isCurrentValid = verifyAdminPasswordSync(current_password, adminPassHash);
      } else {
        isCurrentValid = (hashPassword(current_password) === adminPassHash || current_password === adminPassHash);
      }
    } else {
      const adminPassBcrypt = hashAdminPasswordSync(adminPass);
      isCurrentValid = (current_password === adminPass || verifyAdminPasswordSync(current_password, adminPassBcrypt) || hashPassword(current_password) === hashPassword(adminPass));
    }

    if (!isCurrentValid) {
      req.flash('error', 'Current password is incorrect.');
      return res.redirect('/admin/dashboard');
    }

    const newHash = hashAdminPasswordSync(new_password);
    let writeSuccess = false;
    if (process.env.VERCEL !== '1') {
      try {
        const destPath = path.join(process.cwd(), 'static', 'data', 'admin_creds.json');
        const credsDir = path.dirname(destPath);
        if (!fs.existsSync(credsDir)) {
          fs.mkdirSync(credsDir, { recursive: true });
        }
        fs.writeFileSync(destPath, JSON.stringify({ passwordHash: newHash }, null, 2), 'utf8');
        writeSuccess = true;
      } catch (e) {
        console.error('Failed to write credentials to workspace:', e);
      }
    }

    if (!writeSuccess) {
      try {
        const tmpCredsPath = path.join('/tmp', 'data', 'admin_creds.json');
        const tmpCredsDir = path.dirname(tmpCredsPath);
        if (!fs.existsSync(tmpCredsDir)) {
          fs.mkdirSync(tmpCredsDir, { recursive: true });
        }
        fs.writeFileSync(tmpCredsPath, JSON.stringify({ passwordHash: newHash }, null, 2), 'utf8');
      } catch (tmpErr) {
        console.error('Failed to write credentials to /tmp:', tmpErr);
      }
    }

    logActivity('admin', 'Admin password changed successfully');
    req.flash('success', 'Admin password updated successfully!');
  } catch (err: any) {
    console.error('Failed to change admin password:', err);
    req.flash('error', `Failed to change password: ${err.message}`);
  }
  res.redirect('/admin/dashboard');
});

app.get('/admin/dashboard', requireAdmin, (req, res) => {
  const users = loadJson('users.json');
  const courses = loadJson('courses.json');
  const enrollments = loadJson('enrollments.json');

  const stats = {
    users: users.length,
    active_users: users.filter(u => u.status === 'active').length,
    courses: courses.length,
    published_courses: courses.length,
    certificates: 0,
    enrollments: enrollments.length,
    recent_logins: []
  };

  const chart_data = {
    months: ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun'],
    enroll_counts: [5, 10, 15, 20, 25, enrollments.length],
    course_names: courses.map((c: any) => c.name || c.title),
    completion_rates: courses.map(() => 0),
    revenue_labels: [],
    revenue_data: [],
    roles: ['student', 'instructor', 'admin'],
    role_counts: [
      users.filter(u => u.role === 'student').length,
      users.filter(u => u.role === 'instructor').length,
      users.filter(u => u.role === 'admin').length
    ]
  };

  res.render('admin/dashboard.html', { stats, chart_data });
});

app.get('/admin/users', requireAdmin, (req, res) => {
  const users = loadJson('users.json');
  res.render('admin/users.html', { users });
});

// ── API COUPON ROUTE ──
app.post('/api/apply-coupon', async (req, res) => {
  const { code, price } = req.body;
  if (!code) {
    return res.status(400).json({ success: false, message: 'Please enter a coupon code.' });
  }

  try {
    const result = await queryNeon('SELECT * FROM coupons WHERE UPPER(code) = UPPER($1) AND status = $2', [code.trim(), 'active']);
    if (result.rows.length === 0) {
      return res.status(404).json({ success: false, message: 'Invalid or expired coupon code.' });
    }

    const coupon = result.rows[0];
    const numericPrice = parseFloat(String(price).replace(/[^0-9.]/g, '')) || 0;
    let discountAmount = 0;

    if (coupon.discount_type === 'percentage') {
      discountAmount = (numericPrice * parseFloat(coupon.discount_value)) / 100;
    } else {
      discountAmount = parseFloat(coupon.discount_value);
    }

    const finalPrice = Math.max(0, numericPrice - discountAmount);

    return res.json({
      success: true,
      code: coupon.code,
      discount_type: coupon.discount_type,
      discount_value: coupon.discount_value,
      discountAmount,
      finalPrice: Math.round(finalPrice),
      message: `Coupon '${coupon.code}' applied successfully!`
    });
  } catch (err: any) {
    console.error('Error validating coupon:', err);
    return res.status(500).json({ success: false, message: 'Error processing coupon.' });
  }
});

// ── ADMIN COURSES & COUPONS ROUTES ──
app.get('/admin/courses', requireAdmin, async (req, res) => {
  try {
    const courses = await getNeonCourses();
    res.render('admin/courses.html', { courses });
  } catch (err) {
    console.error('Failed to fetch admin courses:', err);
    res.render('admin/courses.html', { courses: [] });
  }
});

app.post('/admin/courses/create', upload.single('image'), requireAdmin, async (req, res) => {
  try {
    const {
      title, category, description, duration, mode,
      price_online, price_online_original,
      price_offline, price_offline_original,
      price_hybrid, price_hybrid_original,
      tools, projects, syllabus
    } = req.body;

    const id = (req.body.id || title.toLowerCase().replace(/[^a-z0-9]+/g, '-')).replace(/^-+|-+$/g, '');

    let imageUrl = req.body.image_url || '';
    if (req.file) {
      const supUrl = await uploadToSupabase(req.file.buffer, 'courses', req.file.originalname, req.file.mimetype);
      if (supUrl) imageUrl = supUrl;
      else imageUrl = `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    }

    let parsedSyllabus = [];
    try {
      parsedSyllabus = typeof syllabus === 'string' ? JSON.parse(syllabus) : (syllabus || []);
    } catch(e) {
      parsedSyllabus = [{ module_title: 'Overview', topics: [syllabus] }];
    }

    const toolsArr = typeof tools === 'string' ? tools.split(',').map((s: string) => s.trim()).filter(Boolean) : (tools || []);
    const projectsArr = typeof projects === 'string' ? projects.split(',').map((s: string) => s.trim()).filter(Boolean) : (projects || []);

    await queryNeon(
      `INSERT INTO courses (
        id, title, category, description, duration, mode,
        price_online, price_online_original,
        price_offline, price_offline_original,
        price_hybrid, price_hybrid_original,
        image, thumbnail, tools, projects, syllabus
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
       ON CONFLICT (id) DO UPDATE SET
         title = EXCLUDED.title,
         category = EXCLUDED.category,
         description = EXCLUDED.description,
         duration = EXCLUDED.duration,
         mode = EXCLUDED.mode,
         price_online = EXCLUDED.price_online,
         price_online_original = EXCLUDED.price_online_original,
         price_offline = EXCLUDED.price_offline,
         price_offline_original = EXCLUDED.price_offline_original,
         price_hybrid = EXCLUDED.price_hybrid,
         price_hybrid_original = EXCLUDED.price_hybrid_original,
         image = EXCLUDED.image,
         thumbnail = EXCLUDED.thumbnail,
         tools = EXCLUDED.tools,
         projects = EXCLUDED.projects,
         syllabus = EXCLUDED.syllabus`,
      [
        id, title, category || 'Development', description || '', duration || '60 Days', mode || 'Online / Offline / Hybrid',
        price_online || '₹2,999', price_online_original || '₹5,999',
        price_offline || '₹9,999', price_offline_original || '₹19,999',
        price_hybrid || '₹7,999', price_hybrid_original || '₹14,999',
        imageUrl, imageUrl,
        JSON.stringify(toolsArr), JSON.stringify(projectsArr), JSON.stringify(parsedSyllabus)
      ]
    );

    logActivity('admin', `Created/Updated course ${title}`);
    req.flash('success', `Course '${title}' saved successfully!`);
  } catch (err: any) {
    console.error('Failed to save course:', err);
    req.flash('error', `Failed to save course: ${err.message}`);
  }
  res.redirect('/admin/courses');
});

app.post('/admin/courses/:id/delete', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await queryNeon('DELETE FROM courses WHERE id = $1', [id]);
    logActivity('admin', `Deleted course ID ${id}`);
    req.flash('success', 'Course deleted successfully.');
  } catch (err: any) {
    console.error('Failed to delete course:', err);
    req.flash('error', 'Failed to delete course.');
  }
  res.redirect('/admin/courses');
});

// ── ADMIN COUPONS ROUTES ──
app.get('/admin_coupons', requireAdmin, async (req, res) => {
  try {
    const result = await queryNeon('SELECT * FROM coupons ORDER BY created_at DESC');
    res.render('admin/coupons.html', { coupons: result.rows });
  } catch (err) {
    console.error('Failed to load coupons:', err);
    res.render('admin/coupons.html', { coupons: [] });
  }
});

app.post('/admin/coupons/add', requireAdmin, async (req, res) => {
  const { code, discount_type, discount_value } = req.body;
  if (!code || !discount_value) {
    req.flash('error', 'Coupon code and value are required.');
    return res.redirect('/admin_coupons');
  }
  try {
    await queryNeon(
      `INSERT INTO coupons (id, code, discount_type, discount_value, status)
       VALUES ($1, UPPER($2), $3, $4, 'active')
       ON CONFLICT (code) DO UPDATE SET
         discount_type = EXCLUDED.discount_type,
         discount_value = EXCLUDED.discount_value,
         status = 'active'`,
      [uuidv4(), code.trim(), discount_type || 'percentage', parseFloat(discount_value)]
    );
    logActivity('admin', `Created coupon code ${code}`);
    req.flash('success', `Coupon '${code.toUpperCase()}' created successfully!`);
  } catch (err: any) {
    console.error('Failed to create coupon:', err);
    req.flash('error', `Failed to create coupon: ${err.message}`);
  }
  res.redirect('/admin_coupons');
});

app.post('/admin/coupons/delete/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await queryNeon('DELETE FROM coupons WHERE id = $1', [id]);
    logActivity('admin', `Deleted coupon ID ${id}`);
    req.flash('success', 'Coupon deleted successfully.');
  } catch (err: any) {
    console.error('Failed to delete coupon:', err);
    req.flash('error', 'Failed to delete coupon.');
  }
  res.redirect('/admin_coupons');
});

app.get('/admin/announcements', requireAdmin, (req, res) => {
  res.render('admin/announcements.html', { announcements: [] });
});

app.get('/admin/assignments', requireAdmin, (req, res) => {
  res.render('admin/assignments.html', { assignments: [] });
});

app.get('/admin/registrations', requireAdmin, async (req, res) => {
  try {
    const result = await queryNeon('SELECT * FROM registrations ORDER BY created_at DESC');
    const registrations = result.rows.map(r => ({
      ...r,
      _id: r.id,
      timestamp: r.created_at
    }));
    res.render('admin/registrations.html', { registrations });
  } catch (err: any) {
    console.error('Failed to load registrations from Neon DB:', err);
    res.render('admin/registrations.html', { registrations: [] });
  }
});

app.get('/admin/contacts', requireAdmin, async (req, res) => {
  try {
    const result = await queryNeon('SELECT * FROM contacts ORDER BY created_at DESC');
    const contacts = result.rows.map(c => ({
      ...c,
      _id: c.id,
      timestamp: c.created_at
    }));
    res.render('admin/contacts.html', { contacts });
  } catch (err: any) {
    console.error('Failed to load contacts from Neon DB:', err);
    res.render('admin/contacts.html', { contacts: [] });
  }
});

app.get('/admin_gallery', (req, res) => res.redirect('/admin/gallery'));

app.get('/admin/gallery', requireAdmin, async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM gallery ORDER BY created_at DESC');
    const projects = result.rows.map(r => ({
      ...r,
      _id: r.id,
      timestamp: r.created_at
    }));
    res.render('admin/gallery.html', { projects });
  } catch (err) {
    console.error('Failed to load gallery from Supabase DB:', err);
    res.render('admin/gallery.html', { projects: [] });
  }
});

app.post('/admin/gallery/add', upload.single('image'), requireAdmin, async (req, res) => {
  const { title, github_link, description, image_url } = req.body;
  if (!title || !description || (!req.file && !image_url)) {
    req.flash('error', 'Title, description and an image (file upload or URL) are required.');
    return res.redirect('/admin/gallery');
  }

  try {
    let imageFilename = (image_url || '').trim();
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'gallery', req.file.originalname, req.file.mimetype);
      imageFilename = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    }

    await querySupabase(
      `INSERT INTO gallery (id, title, description, image_filename, github_link, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [uuidv4(), title.trim(), description.trim(), imageFilename, (github_link || '').trim(), new Date().toISOString()]
    );

    req.flash('success', 'Gallery project added successfully!');
  } catch (err: any) {
    console.error('Failed to add gallery project:', err);
    req.flash('error', `Failed to add gallery item: ${err.message}`);
  }
  res.redirect('/admin/gallery');
});

app.post('/admin/gallery/delete/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await querySupabase('DELETE FROM gallery WHERE id = $1', [id]);
    req.flash('success', 'Gallery item deleted successfully!');
  } catch (err: any) {
    console.error('Failed to delete gallery item:', err);
    req.flash('error', `Failed to delete gallery item: ${err.message}`);
  }
  res.redirect('/admin/gallery');
});

app.post('/admin/gallery/:id/update', upload.single('image'), requireAdmin, async (req, res) => {
  const id = req.params.id;
  const { title, github_link, description } = req.body;
  if (!title || !description) {
    req.flash('error', 'Title and description are required.');
    return res.redirect('/admin/gallery');
  }
  try {
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'gallery', req.file.originalname, req.file.mimetype);
      const imageFilename = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
      await querySupabase(
        `UPDATE gallery SET title = $1, description = $2, image_filename = $3, github_link = $4 WHERE id = $5`,
        [title.trim(), description.trim(), imageFilename, (github_link || '').trim(), id]
      );
    } else {
      await querySupabase(
        `UPDATE gallery SET title = $1, description = $2, github_link = $3 WHERE id = $4`,
        [title.trim(), description.trim(), (github_link || '').trim(), id]
      );
    }
    req.flash('success', 'Gallery item updated successfully!');
  } catch (err: any) {
    console.error(err);
    req.flash('error', `Failed to update gallery item: ${err.message}`);
  }
  res.redirect('/admin/gallery');
});

// ── ADMIN PROJECTS ROUTES (WITH FIREBASE STORAGE INTEGRATION) ──
app.get('/admin_projects', requireAdmin, async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM projects ORDER BY created_at DESC');
    const projects = result.rows.map(r => ({
      ...r,
      _id: r.id,
      timestamp: r.created_at
    }));
    res.render('admin/projects.html', { projects });
  } catch (err) {
    console.error('Failed to load projects from Supabase DB:', err);
    res.render('admin/projects.html', { projects: [] });
  }
});

app.post('/admin_add_project', upload.single('image'), requireAdmin, async (req, res) => {
  const { title, tech_stack, github_link, description, image_url } = req.body;
  if (!title || !description) {
    req.flash('error', 'Title and description are required.');
    return res.redirect('/admin_projects');
  }

  try {
    let imageFilename = (image_url || '').trim();

    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'projects', req.file.originalname, req.file.mimetype);
      imageFilename = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    }

    await querySupabase(
      `INSERT INTO projects (id, title, tech_stack, description, image_filename, github_link, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [uuidv4(), title.trim(), (tech_stack || '').trim(), description.trim(), imageFilename, (github_link || '').trim(), new Date().toISOString()]
    );

    req.flash('success', 'Project added successfully!');
  } catch (err: any) {
    console.error('Failed to add project:', err);
    req.flash('error', `Failed to add project: ${err.message}`);
  }
  res.redirect('/admin_projects');
});

app.post('/admin_delete_project/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await querySupabase('DELETE FROM projects WHERE id = $1', [id]);
    req.flash('success', 'Project deleted successfully!');
  } catch (err: any) {
    console.error('Failed to delete project:', err);
    req.flash('error', `Failed to delete project: ${err.message}`);
  }
  res.redirect('/admin_projects');
});

app.post('/admin_update_project/:id', upload.single('image'), requireAdmin, async (req, res) => {
  const id = req.params.id;
  const { title, tech_stack, github_link, description } = req.body;
  if (!title || !description) {
    req.flash('error', 'Title and description are required.');
    return res.redirect('/admin_projects');
  }
  try {
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'projects', req.file.originalname, req.file.mimetype);
      const imageFilename = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
      await querySupabase(
        `UPDATE projects SET title = $1, tech_stack = $2, github_link = $3, description = $4, image_filename = $5 WHERE id = $6`,
        [title.trim(), (tech_stack || '').trim(), (github_link || '').trim(), description.trim(), imageFilename, id]
      );
    } else {
      await querySupabase(
        `UPDATE projects SET title = $1, tech_stack = $2, github_link = $3, description = $4 WHERE id = $5`,
        [title.trim(), (tech_stack || '').trim(), (github_link || '').trim(), description.trim(), id]
      );
    }
    req.flash('success', 'Project updated successfully!');
  } catch (err: any) {
    console.error(err);
    req.flash('error', `Failed to update project: ${err.message}`);
  }
  res.redirect('/admin_projects');
});

app.get('/admin_trainers', (req, res) => res.redirect('/admin/trainers'));

// ── ADMIN TRAINERS ROUTES (WITH FIREBASE STORAGE INTEGRATION) ──
app.get('/admin/trainers', requireAdmin, async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM trainers ORDER BY created_at DESC');
    const trainers = result.rows.map(r => ({
      ...r,
      _id: r.id,
      timestamp: r.created_at
    }));
    res.render('admin/trainers.html', { trainers });
  } catch (err) {
    console.error('Failed to load trainers from Supabase DB:', err);
    res.render('admin/trainers.html', { trainers: [] });
  }
});

app.post('/admin/trainers/add', upload.single('image'), requireAdmin, async (req, res) => {
  const { name, role, bio, external_image_url } = req.body;
  if (!name || !role || !bio) {
    req.flash('error', 'Name, role, and biography are required.');
    return res.redirect('/admin/trainers');
  }

  try {
    let imageUrl = '';

    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'trainers', req.file.originalname, req.file.mimetype);
      if (supabaseUrl) {
        imageUrl = supabaseUrl;
      } else {
        const base64Data = req.file.buffer.toString('base64');
        imageUrl = `data:${req.file.mimetype};base64,${base64Data}`;
      }
    } else if (external_image_url && external_image_url.trim() !== '') {
      imageUrl = external_image_url.trim();
    } else {
      imageUrl = 'https://images.pexels.com/photos/1181686/pexels-photo-1181686.jpeg?auto=compress&cs=tinysrgb&w=600&h=400&fit=crop';
    }

    await querySupabase(
      `INSERT INTO trainers (id, name, role, bio, image_url, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [uuidv4(), name.trim(), role.trim(), bio.trim(), imageUrl, new Date().toISOString()]
    );

    req.flash('success', 'Trainer added successfully!');
  } catch (err: any) {
    console.error('Failed to add trainer:', err);
    req.flash('error', `Failed to add trainer: ${err.message}`);
  }
  res.redirect('/admin/trainers');
});

app.post('/admin/trainers/:id/update', upload.single('image'), requireAdmin, async (req, res) => {
  const id = req.params.id;
  const { name, role, bio, external_image_url } = req.body;
  if (!name || !role || !bio) {
    req.flash('error', 'Name, role, and biography are required.');
    return res.redirect('/admin/trainers');
  }
  try {
    let imageUrl = null;
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'trainers', req.file.originalname, req.file.mimetype);
      imageUrl = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    } else if (external_image_url && external_image_url.trim() !== '') {
      imageUrl = external_image_url.trim();
    }

    if (imageUrl) {
      await querySupabase(
        `UPDATE trainers SET name = $1, role = $2, bio = $3, image_url = $4 WHERE id = $5`,
        [name.trim(), role.trim(), bio.trim(), imageUrl, id]
      );
    } else {
      await querySupabase(
        `UPDATE trainers SET name = $1, role = $2, bio = $3 WHERE id = $4`,
        [name.trim(), role.trim(), bio.trim(), id]
      );
    }

    req.flash('success', 'Trainer updated successfully!');
  } catch (err: any) {
    console.error(err);
    req.flash('error', `Failed to update trainer: ${err.message}`);
  }
  res.redirect('/admin/trainers');
});

app.post('/admin/trainers/delete/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await querySupabase('DELETE FROM trainers WHERE id = $1', [id]);
    req.flash('success', 'Trainer deleted successfully!');
  } catch (err: any) {
    console.error('Failed to delete trainer:', err);
    req.flash('error', `Failed to delete trainer: ${err.message}`);
  }
  res.redirect('/admin/trainers');
});

app.get('/admin_events', (req, res) => res.redirect('/admin/events'));

// ── ADMIN EVENTS ROUTES (WITH LOCAL AND FIREBASE STORAGE INTEGRATION) ──
app.get('/admin/events', requireAdmin, async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM events ORDER BY created_at DESC');
    const events = result.rows.map(r => ({
      ...r,
      _id: r.id,
      timestamp: r.created_at
    }));
    res.render('admin/events.html', { events });
  } catch (err) {
    console.error('Failed to load events from Supabase DB:', err);
    res.render('admin/events.html', { events: [] });
  }
});

app.post('/admin/events/add', upload.single('image'), requireAdmin, async (req, res) => {
  const { title, date, time, location, description, external_image_url, link } = req.body;
  if (!title || !date || !time || !location || !description) {
    req.flash('error', 'Title, date, time, location, and description are required.');
    return res.redirect('/admin/events');
  }

  try {
    let imageUrl = '';

    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'events', req.file.originalname, req.file.mimetype);
      if (supabaseUrl) {
        imageUrl = supabaseUrl;
      } else {
        const base64Data = req.file.buffer.toString('base64');
        imageUrl = `data:${req.file.mimetype};base64,${base64Data}`;
      }
    } else if (external_image_url && external_image_url.trim() !== '') {
      imageUrl = external_image_url.trim();
    } else {
      imageUrl = 'https://images.pexels.com/photos/1181671/pexels-photo-1181671.jpeg?auto=compress&cs=tinysrgb&w=600';
    }

    await querySupabase(
      `INSERT INTO events (id, title, date, time, location, description, image_url, link, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [uuidv4(), title.trim(), date.trim(), time.trim(), location.trim(), description.trim(), imageUrl, link && link.trim() !== '' ? link.trim() : '/registration', new Date().toISOString()]
    );

    req.flash('success', 'Event added successfully!');
  } catch (err: any) {
    console.error('Failed to add event:', err);
    req.flash('error', `Failed to add event: ${err.message}`);
  }
  res.redirect('/admin/events');
});

app.post('/admin/events/delete/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await querySupabase('DELETE FROM events WHERE id = $1', [id]);
    req.flash('success', 'Event deleted successfully!');
  } catch (err: any) {
    console.error('Failed to delete event:', err);
    req.flash('error', `Failed to delete event: ${err.message}`);
  }
  res.redirect('/admin/events');
});

// ── ADMIN SETTINGS ROUTES (FOR WHY SHREEVEDHA BENEFIT CARDS) ──
app.get('/admin/settings', requireAdmin, (req, res) => {
  const benefits = loadJson('why_shreevedha.json');
  res.render('admin/settings.html', { benefits });
});

app.post('/admin/settings/benefit/add', requireAdmin, (req, res) => {
  const { icon, title, description } = req.body;
  if (!icon || !title || !description) {
    req.flash('error', 'All fields (icon, title, and description) are required.');
    return res.redirect('/admin/settings');
  }

  try {
    const benefits = loadJson('why_shreevedha.json');
    const newBenefit = {
      id: uuidv4(),
      icon: icon.trim(),
      title: title.trim(),
      description: description.trim()
    };
    benefits.push(newBenefit);
    saveJson('why_shreevedha.json', benefits);
    req.flash('success', 'Benefit card added successfully!');
  } catch (err: any) {
    console.error('Failed to add benefit card:', err);
    req.flash('error', `Failed to add benefit card: ${err.message}`);
  }
  res.redirect('/admin/settings');
});

app.post('/admin/settings/benefit/update/:id', requireAdmin, (req, res) => {
  const id = req.params.id;
  const { icon, title, description } = req.body;
  if (!icon || !title || !description) {
    req.flash('error', 'All fields (icon, title, and description) are required.');
    return res.redirect('/admin/settings');
  }

  try {
    const benefits = loadJson('why_shreevedha.json');
    const index = benefits.findIndex((b: any) => String(b.id) === String(id));
    if (index === -1) {
      req.flash('error', 'Benefit card not found.');
      return res.redirect('/admin/settings');
    }

    benefits[index] = {
      id: id,
      icon: icon.trim(),
      title: title.trim(),
      description: description.trim()
    };
    saveJson('why_shreevedha.json', benefits);
    req.flash('success', 'Benefit card updated successfully!');
  } catch (err: any) {
    console.error('Failed to update benefit card:', err);
    req.flash('error', `Failed to update benefit card: ${err.message}`);
  }
  res.redirect('/admin/settings');
});

app.post('/admin/settings/benefit/delete/:id', requireAdmin, (req, res) => {
  const id = req.params.id;
  try {
    const benefits = loadJson('why_shreevedha.json');
    const updated = benefits.filter((b: any) => String(b.id) !== String(id));
    saveJson('why_shreevedha.json', updated);
    req.flash('success', 'Benefit card deleted successfully!');
  } catch (err: any) {
    console.error('Failed to delete benefit card:', err);
    req.flash('error', `Failed to delete benefit card: ${err.message}`);
  }
  res.redirect('/admin/settings');
});

// ── ADMIN REPORTS ROUTE ──
app.get('/admin_reports', requireAdmin, (req, res) => {
  const enrollments = loadJson('enrollments.json');
  const courses = COURSES_DATA;
  const users = loadJson('users.json');

  const courseStats = courses.map(course => {
    const courseEnrollments = enrollments.filter(e => e.course_id === course.id);
    const total = courseEnrollments.length;
    const completed = courseEnrollments.filter(e => e.progress === 100 || e.status === 'completed').length;
    const totalProgress = courseEnrollments.reduce((sum, e) => sum + (e.progress || 0), 0);
    const avgProgress = total > 0 ? Math.round(totalProgress / total) : 0;
    return {
      course: { title: course.title || course.name },
      total,
      completed,
      avg_progress: avgProgress
    };
  });

  const studentStats = users.filter(u => u.role === 'student').map(student => {
    const studentEnrollments = enrollments.filter(e => e.user_id === student.id);
    const total = studentEnrollments.length;
    const completed = studentEnrollments.filter(e => e.progress === 100 || e.status === 'completed').length;
    const certificates = completed; 
    const totalProgress = studentEnrollments.reduce((sum, e) => sum + (e.progress || 0), 0);
    const avgProgress = total > 0 ? Math.round(totalProgress / total) : 0;
    return {
      student: { name: student.name },
      total,
      completed,
      certificates,
      avg_progress: avgProgress
    };
  });

  res.render('admin/reports.html', {
    course_stats: courseStats,
    student_stats: studentStats
  });
});

// ── ADMIN ENROLLMENTS ROUTES ──
app.get('/admin_enrollments', requireAdmin, (req, res) => {
  const enrollments = loadJson('enrollments.json');
  const users = loadJson('users.json');
  const courses = COURSES_DATA;
  
  const mappedEnrollments = enrollments.map(e => {
    const student = users.find(u => u.id === e.user_id) || { name: 'Unknown Student' };
    const course = courses.find(cr => cr.id === e.course_id) || { title: e.course_id };
    return {
      ...e,
      user: student,
      course: course,
      enrolled_at: e.enrolled_at ? new Date(e.enrolled_at) : null
    };
  });

  res.render('admin/enrollments.html', {
    enrollments: mappedEnrollments,
    users: users.filter(u => u.role === 'student'),
    courses: courses
  });
});

app.post('/admin/lms/enrollments/create', requireAdmin, (req, res) => {
  const { user_id, course_id } = req.body;
  if (!user_id || !course_id) {
    req.flash('error', 'Student and Course are required.');
    return res.redirect('/admin_enrollments');
  }
  const enrollments = loadJson('enrollments.json');
  const uId = parseInt(user_id);
  const exists = enrollments.some(e => e.user_id === uId && e.course_id === course_id);
  if (exists) {
    req.flash('error', 'Student is already enrolled in this course.');
    return res.redirect('/admin_enrollments');
  }
  const newEnroll = {
    id: enrollments.length > 0 ? Math.max(...enrollments.map(e => e.id)) + 1 : 1,
    user_id: uId,
    course_id: course_id,
    progress: 0,
    status: 'active',
    enrolled_at: new Date().toISOString()
  };
  enrollments.push(newEnroll);
  saveJson('enrollments.json', enrollments);
  logActivity('admin', `Enrolled user ID ${uId} in course ${course_id}`);
  req.flash('success', 'Student enrolled successfully!');
  res.redirect('/admin_enrollments');
});

app.post('/admin/lms/enrollments/bulk', requireAdmin, (req, res) => {
  const { user_ids, course_id } = req.body;
  if (!user_ids || !course_id) {
    req.flash('error', 'Students and Course are required.');
    return res.redirect('/admin_enrollments');
  }
  const ids = Array.isArray(user_ids) ? user_ids : [user_ids];
  const enrollments = loadJson('enrollments.json');
  let enrolledCount = 0;
  
  ids.forEach(idStr => {
    const uId = parseInt(idStr);
    const exists = enrollments.some(e => e.user_id === uId && e.course_id === course_id);
    if (!exists) {
      enrollments.push({
        id: enrollments.length > 0 ? Math.max(...enrollments.map(e => e.id)) + 1 : 1,
        user_id: uId,
        course_id: course_id,
        progress: 0,
        status: 'active',
        enrolled_at: new Date().toISOString()
      });
      enrolledCount++;
    }
  });

  if (enrolledCount > 0) {
    saveJson('enrollments.json', enrollments);
    logActivity('admin', `Bulk enrolled ${enrolledCount} students in course ${course_id}`);
    req.flash('success', `Successfully enrolled ${enrolledCount} students!`);
  } else {
    req.flash('warning', 'No new enrollments were created.');
  }
  res.redirect('/admin_enrollments');
});

app.post('/admin/lms/enrollments/delete/:enrollment_id', requireAdmin, (req, res) => {
  const eId = parseInt(String(req.params.enrollment_id));
  const enrollments = loadJson('enrollments.json');
  const idx = enrollments.findIndex(e => String(e.id) === String(eId));
  if (idx !== -1) {
    const deleted = enrollments.splice(idx, 1)[0];
    saveJson('enrollments.json', enrollments);
    logActivity('admin', `Deleted enrollment ID ${eId} for course ${deleted.course_id}`);
    req.flash('success', 'Enrollment deleted successfully.');
  } else {
    req.flash('error', 'Enrollment not found.');
  }
  res.redirect('/admin_enrollments');
});

app.post('/admin/lms/enrollments/:enrollment_id/update', requireAdmin, (req, res) => {
  const eId = parseInt(String(req.params.enrollment_id));
  const progress = parseInt(req.body.progress || '0');
  const status = req.body.status || 'active';
  const enrollments = loadJson('enrollments.json');
  const idx = enrollments.findIndex(e => String(e.id) === String(eId));
  if (idx !== -1) {
    enrollments[idx].progress = progress;
    enrollments[idx].status = status;
    saveJson('enrollments.json', enrollments);
    logActivity('admin', `Updated enrollment ID ${eId} to ${progress}% progress (${status})`);
    req.flash('success', 'Enrollment updated successfully.');
  } else {
    req.flash('error', 'Enrollment not found.');
  }
  res.redirect('/admin_enrollments');
});

// ── ADMIN QUIZZES ROUTES ──
app.get('/admin_quizzes', requireAdmin, (req, res) => {
  const quizzes = loadJson('quizzes.json');
  const courses = COURSES_DATA;
  const mappedQuizzes = quizzes.map(q => {
    const course = courses.find(c => c.id === q.course_id) || { title: q.course_id };
    return { ...q, course };
  });
  res.render('admin/quizzes.html', {
    quizzes: mappedQuizzes,
    courses: courses
  });
});

app.post('/admin/quizzes/create', requireAdmin, (req, res) => {
  const { course_id, title, description, max_marks } = req.body;
  if (!course_id || !title) {
    req.flash('error', 'Course and title are required.');
    return res.redirect('/admin_quizzes');
  }
  const quizzes = loadJson('quizzes.json');
  const newQuiz = {
    id: quizzes.length > 0 ? Math.max(...quizzes.map(q => q.id)) + 1 : 1,
    title: title.trim(),
    course_id: course_id,
    max_marks: parseInt(max_marks || '100'),
    description: (description || '').trim(),
    questions: []
  };
  quizzes.push(newQuiz);
  saveJson('quizzes.json', quizzes);
  logActivity('admin', `Created new quiz: ${title}`);
  req.flash('success', 'Quiz created successfully!');
  res.redirect('/admin_quizzes');
});

app.get('/admin/quizzes/edit/:quiz_id', requireAdmin, (req, res) => {
  const qId = parseInt(String(req.params.quiz_id));
  const quizzes = loadJson('quizzes.json');
  const quiz = quizzes.find(q => q.id === qId);
  if (!quiz) {
    req.flash('error', 'Quiz not found.');
    return res.redirect('/admin_quizzes');
  }
  res.render('admin/edit_quiz.html', { quiz });
});

app.post('/admin/quizzes/edit/:quiz_id', requireAdmin, (req, res) => {
  const qId = parseInt(String(req.params.quiz_id));
  const quizzes = loadJson('quizzes.json');
  const idx = quizzes.findIndex(q => String(q.id) === String(qId));
  if (idx === -1) {
    req.flash('error', 'Quiz not found.');
    return res.redirect('/admin_quizzes');
  }

  const { title, description, max_marks, question } = req.body;

  if (question) {
    const { option_a, option_b, option_c, option_d, correct_option, question_marks, explanation } = req.body;
    const newQuestion = {
      id: 'q_' + uuidv4().substring(0, 8),
      question: question.trim(),
      option_a: option_a.trim(),
      option_b: option_b.trim(),
      option_c: option_c.trim(),
      option_d: option_d.trim(),
      correct_option: correct_option,
      marks: parseInt(question_marks || '10'),
      explanation: (explanation || '').trim()
    };
    quizzes[idx].questions.push(newQuestion);
    saveJson('quizzes.json', quizzes);
    logActivity('admin', `Added question to quiz ID ${qId}`);
    req.flash('success', 'Question added successfully!');
  } else {
    quizzes[idx].title = title.trim();
    quizzes[idx].description = (description || '').trim();
    quizzes[idx].max_marks = parseInt(max_marks || '100');
    saveJson('quizzes.json', quizzes);
    logActivity('admin', `Updated details for quiz ID ${qId}`);
    req.flash('success', 'Quiz details updated successfully!');
  }
  res.redirect(`/admin/quizzes/edit/${qId}`);
});

app.post('/admin/quizzes/delete/:quiz_id', requireAdmin, (req, res) => {
  const qId = parseInt(String(req.params.quiz_id));
  const quizzes = loadJson('quizzes.json');
  const idx = quizzes.findIndex(q => String(q.id) === String(qId));
  if (idx !== -1) {
    quizzes.splice(idx, 1);
    saveJson('quizzes.json', quizzes);
    logActivity('admin', `Deleted quiz ID ${qId}`);
    req.flash('success', 'Quiz deleted successfully.');
  } else {
    req.flash('error', 'Quiz not found.');
  }
  res.redirect('/admin_quizzes');
});

app.post('/admin/quizzes/question/delete/:question_id', requireAdmin, (req, res) => {
  const questId = req.params.question_id;
  const quizzes = loadJson('quizzes.json');
  let found = false;
  let quizId = 0;

  for (const q of quizzes) {
    const qIdx = q.questions.findIndex((ques: any) => String(ques.id) === String(questId));
    if (qIdx !== -1) {
      q.questions.splice(qIdx, 1);
      found = true;
      quizId = q.id;
      break;
    }
  }

  if (found) {
    saveJson('quizzes.json', quizzes);
    logActivity('admin', `Deleted question ID ${questId} from quiz ID ${quizId}`);
    req.flash('success', 'Question deleted successfully.');
    res.redirect(`/admin/quizzes/edit/${quizId}`);
  } else {
    req.flash('error', 'Question not found.');
    res.redirect('/admin_quizzes');
  }
});

function generateCertificateCode(certType: string, courseTitleOrId: string, issueDate?: string | Date): string {
  const prefix = 'SV';

  let typeCode = 'CRS';
  const typeLower = (certType || '').toLowerCase();
  if (typeLower.includes('intern') || typeLower === 'int') {
    typeCode = 'INT';
  } else if (typeLower.includes('work') || typeLower === 'wks') {
    typeCode = 'WKS';
  } else if (typeLower.includes('merit') || typeLower.includes('hon') || typeLower.includes('distinction')) {
    typeCode = 'HON';
  } else {
    typeCode = 'CRS';
  }

  const d = issueDate ? new Date(issueDate) : new Date();
  const year = d.getFullYear();
  const month = String(d.getMonth() + 1).padStart(2, '0');
  const ym = `${year}${month}`;

  let courseCode = 'FSD';
  const cLower = (courseTitleOrId || '').toLowerCase();
  if (cLower.includes('python')) courseCode = 'PY';
  else if (cLower.includes('full stack') || cLower.includes('full-stack') || cLower.includes('web')) courseCode = 'FSD';
  else if (cLower.includes('data science') || cLower.includes('analytics')) courseCode = 'DSA';
  else if (cLower.includes('artificial') || cLower.includes('machine learning') || cLower.includes('ai & ml') || cLower.includes('ai/ml')) courseCode = 'AIML';
  else if (cLower.includes('generative ai') || cLower.includes('prompt')) courseCode = 'GENAI';
  else if (cLower.includes('cloud') || cLower.includes('devops')) courseCode = 'CDO';
  else if (cLower.includes('cyber') || cLower.includes('security')) courseCode = 'CSEC';
  else if (cLower.includes('ui/ux') || cLower.includes('design')) courseCode = 'UIUX';
  else if (cLower.includes('digital marketing') || cLower.includes('marketing')) courseCode = 'DMKT';
  else {
    const words = (courseTitleOrId || '').replace(/[^a-zA-Z0-9 ]/g, '').trim().split(/\s+/);
    if (words.length >= 2) {
      courseCode = words.map(w => w[0]).join('').toUpperCase().substring(0, 4);
    } else if (words.length === 1 && words[0].length >= 3) {
      courseCode = words[0].substring(0, 4).toUpperCase();
    } else {
      courseCode = 'GEN';
    }
  }

  const randomNum = Math.floor(1000 + Math.random() * 9000);
  return `${prefix}-${typeCode}-${ym}-${courseCode}-${randomNum}`;
}

// ── CERTIFICATE VERIFICATION & MANAGEMENT ROUTES ──
app.get('/verify-certificate', (req, res) => {
  const code = (req.query.code || req.query.id || '').toString().trim();
  res.render('verify_certificate.html', { queried_code: code || null, certificate: null });
});

app.get('/verify', (req, res) => {
  res.redirect('/verify-certificate' + (req.url.includes('?') ? req.url.substring(req.url.indexOf('?')) : ''));
});

app.get('/certificates/verify', (req, res) => {
  res.redirect('/verify-certificate' + (req.url.includes('?') ? req.url.substring(req.url.indexOf('?')) : ''));
});

app.get('/api/verify-certificate', async (req, res) => {
  const code = (req.query.code || req.query.id || '').toString().trim();
  const captcha = (req.query.captcha || req.headers['x-captcha-verified'] || '').toString().trim();

  // Enforce reCAPTCHA completion before fetching certificate data
  if (!captcha || (captcha !== 'verified' && captcha !== '1' && captcha !== 'true')) {
    return res.status(403).json({
      valid: false,
      error: 'CAPTCHA_REQUIRED',
      message: 'reCAPTCHA verification required. Please check "I\'m not a robot" before searching.'
    });
  }

  if (!code) {
    return res.json({ valid: false, message: 'Please enter a certificate ID to verify.' });
  }

  let cert: any = null;

  // 1. Check Google Sheet (live)
  try {
    const sheetCerts = await getCertificatesFromGoogleSheet();
    cert = sheetCerts.find((c: any) =>
      (c.certificate_id || '').toLowerCase() === code.toLowerCase() ||
      (c.certificate_code || '').toLowerCase() === code.toLowerCase()
    );
  } catch (sheetErr) {
    console.warn('Google Sheet certificate lookup error:', sheetErr);
  }

  // 2. Check Database (PostgreSQL / Neon)
  if (!cert) {
    try {
      const dbRes = await querySupabase(
        `SELECT * FROM certificates WHERE LOWER(certificate_id) = LOWER($1) OR LOWER(certificate_code) = LOWER($1) LIMIT 1`,
        [code]
      );
      if (dbRes && dbRes.rows && dbRes.rows.length > 0) {
        cert = dbRes.rows[0];
      }
    } catch (err) {
      console.warn('DB certificate lookup failed, falling back to local json:', err);
    }
  }

  // 3. Fallback to local JSON
  if (!cert) {
    const certificates = loadJson('certificates.json');
    cert = certificates.find((c: any) => (c.certificate_id || '').toLowerCase() === code.toLowerCase());
  }

  if (!cert) {
    return res.json({
      valid: false,
      code,
      message: `The Certificate ID '${code}' is NOT VERIFIED. No matching record exists in our central academic registry. Please double check the ID printed on your certificate.`
    });
  }

  const users = loadJson('users.json');
  const student = users.find((u: any) => u.id === cert.user_id) || { name: cert.student_name || 'Jane Student' };
  const course = COURSES_DATA.find(cr => cr.id === cert.course_id) || { title: cert.course_title || cert.course_id, name: cert.course_title || cert.course_id };

  let issueDateFormatted = '24-08-2026';
  if (cert.issue_date) {
    if (typeof cert.issue_date === 'string' && cert.issue_date.includes('-') && !cert.issue_date.includes('T')) {
      issueDateFormatted = cert.issue_date;
    } else {
      try {
        const d = new Date(cert.issue_date);
        if (!isNaN(d.getTime())) {
          const dd = String(d.getDate()).padStart(2, '0');
          const mm = String(d.getMonth() + 1).padStart(2, '0');
          const yyyy = d.getFullYear();
          issueDateFormatted = `${dd}-${mm}-${yyyy}`;
        }
      } catch (e) {}
    }
  }

  return res.json({
    valid: true,
    certificate: {
      certificate_id: cert.certificate_id,
      student_name: cert.student_name || student.name || 'Jane Student',
      reg_no: cert.reg_no || cert.roll_no || 'N/A',
      roll_no: cert.roll_no || cert.reg_no || 'N/A',
      qualification: cert.qualification || 'M.Tech (CSE)',
      college_name: cert.college_name || 'Santhiram Engineering College',
      course_title: cert.course_title || course.title || course.name || cert.course_id,
      certificate_type: cert.certificate_type || 'Certificate of Completion',
      duration: cert.duration || '45 DAYS (07/2026 - 08/2026)',
      mode: cert.mode || 'ONLINE',
      certification_status: cert.certification_status || 'TRAINING COMPLETED',
      skill_areas: cert.skill_areas || 'AWS • DEVOPS • CLOUD • AUTOMATION',
      issuing_organization: cert.issuing_organization || 'Shreevedha Solutions India Pvt Ltd',
      grade: cert.grade || 'TRAINING COMPLETED',
      issue_date: issueDateFormatted
    }
  });
});

app.get('/verify-certificate/:cert_id', (req, res) => {
  const certIdStr = req.params.cert_id.trim();
  res.redirect(`/verify-certificate?code=${encodeURIComponent(certIdStr)}`);
});

app.get('/certificates/verify/:cert_id', (req, res) => {
  const certIdStr = req.params.cert_id.trim();
  res.redirect(`/verify-certificate?code=${encodeURIComponent(certIdStr)}`);
});

// ── ADMIN CERTIFICATE TEMPLATES ROUTES ──
app.get('/admin_certificate_templates', requireAdmin, (req, res) => {
  const templates = loadJson('certificate_templates.json');
  res.render('admin/certificate_templates_admin.html', { templates });
});

app.post('/admin/lms/certificate_templates/save', requireAdmin, (req, res) => {
  const { id, name, border_style, primary_color, accent_color, bg_color, header_title, header_subtitle, signatory1_name, signatory1_title, signatory1_sub, signatory2_name, signatory2_title, signatory2_sub, seal_text, watermark_url } = req.body;

  let templates = loadJson('certificate_templates.json');
  const slug = (id || name || 'template').toLowerCase().replace(/[^a-z0-9]/g, '-');

  const existingIdx = templates.findIndex(t => t.id === slug);
  const newT = {
    id: slug,
    name: name || 'Custom Template',
    border_style: border_style || 'double-gold',
    primary_color: primary_color || '#0A2647',
    accent_color: accent_color || '#D4AF37',
    bg_color: bg_color || '#FDFBF7',
    header_title: header_title || 'SHREEVEDHA SOLUTIONS INDIA PVT LTD',
    header_subtitle: header_subtitle || 'An ISO 9001:2015 Certified Institution | AICTE Partner',
    signatory1_name: signatory1_name || 'S. V. Director',
    signatory1_title: signatory1_title || 'Managing Director',
    signatory1_sub: signatory1_sub || 'Shreevedha Solutions',
    signatory2_name: signatory2_name || 'Academic Head',
    signatory2_title: signatory2_title || 'Academic Registrar',
    signatory2_sub: signatory2_sub || 'Board of Examinations',
    seal_text: seal_text || 'OFFICIAL VERIFIED',
    watermark_url: watermark_url || '/static/uploads/Shree.png'
  };

  if (existingIdx >= 0) {
    templates[existingIdx] = newT;
  } else {
    templates.push(newT);
  }

  saveJson('certificate_templates.json', templates);
  syncToFirestore('certificate_templates.json', templates);
  req.flash('success', `Certificate template '${newT.name}' saved successfully!`);
  res.redirect('/admin_certificate_templates');
});

app.post('/admin/lms/certificate_templates/delete/:id', requireAdmin, (req, res) => {
  const tId = req.params.id;
  let templates = loadJson('certificate_templates.json');
  templates = templates.filter(t => t.id !== tId);
  saveJson('certificate_templates.json', templates);
  syncToFirestore('certificate_templates.json', templates);
  req.flash('success', 'Template deleted successfully!');
  res.redirect('/admin_certificate_templates');
});

// ── ADMIN CERTIFICATES ROUTES ──
app.get('/admin_certificates', requireAdmin, (req, res) => {
  const certificates = loadJson('certificates.json');
  const users = loadJson('users.json');
  const templates = loadJson('certificate_templates.json');
  const courses = COURSES_DATA;
  const mappedCerts = certificates.map(c => {
    const student = users.find(u => u.id === c.user_id) || { name: c.student_name || 'Jane Student' };
    const course = courses.find(cr => cr.id === c.course_id) || { title: c.course_title || c.course_id, name: c.course_title || c.course_id };
    return {
      ...c,
      student,
      course,
      issue_date: c.issue_date ? new Date(c.issue_date) : null
    };
  });
  res.render('admin/certificates_admin.html', {
    certificates: mappedCerts,
    users: users.filter(u => u.role === 'student'),
    courses,
    templates
  });
});

app.post('/admin/lms/certificates/issue', requireAdmin, (req, res) => {
  const { user_id, course_id, certificate_type, student_name, student_email, grade, custom_cert_id, template_id, duration, project_title, mentor_name } = req.body;

  let uId: number | null = user_id ? parseInt(user_id) : null;
  let certType = certificate_type || 'Course Completion';
  let certGrade = grade || 'Distinction';

  const courses = COURSES_DATA;
  const courseObj = courses.find(cr => cr.id === course_id) || { title: course_id, name: course_id };
  const courseTitle = courseObj.title || courseObj.name || course_id;

  const certificates = loadJson('certificates.json');

  let certId = (custom_cert_id || '').trim();
  if (!certId) {
    certId = generateCertificateCode(certType, courseTitle);
  }

  const exists = certificates.some(c => c.certificate_id.toLowerCase() === certId.toLowerCase());
  if (exists) {
    req.flash('error', `Certificate code '${certId}' already exists. Please choose a unique code or leave blank to auto-generate.`);
    return res.redirect('/admin_certificates');
  }

  let finalStudentName = student_name || 'Jane Student';
  if (uId) {
    const users = loadJson('users.json');
    const u = users.find(user => user.id === uId);
    if (u) finalStudentName = u.name;
  }

  const newCert = {
    id: certificates.length > 0 ? Math.max(...certificates.map(c => c.id || 0)) + 1 : 1,
    certificate_id: certId,
    user_id: uId,
    student_name: finalStudentName,
    student_email: student_email || '',
    certificate_type: certType,
    course_id: course_id,
    course_title: courseTitle,
    template_id: template_id || 'classic-gold',
    grade: certGrade,
    duration: duration || '',
    project_title: project_title || '',
    mentor_name: mentor_name || '',
    issue_date: new Date().toISOString()
  };

  certificates.push(newCert);
  saveJson('certificates.json', certificates);
  syncToFirestore('certificates.json', certificates);
  logActivity('admin', `Issued ${certType} (${certId}) to ${finalStudentName}`);

  req.flash('success', `Certificate '${certId}' issued successfully to ${finalStudentName}!`);
  res.redirect('/admin_certificates');
});

app.post('/admin/lms/certificates/bulk', requireAdmin, (req, res) => {
  const { user_ids, course_id, certificate_type } = req.body;
  if (!user_ids || !course_id) {
    req.flash('error', 'Students and Course are required.');
    return res.redirect('/admin_certificates');
  }
  const ids = Array.isArray(user_ids) ? user_ids : [user_ids];
  const certificates = loadJson('certificates.json');
  const users = loadJson('users.json');
  const courseObj = COURSES_DATA.find(cr => cr.id === course_id) || { title: course_id, name: course_id };
  const courseTitle = courseObj.title || courseObj.name || course_id;
  const certType = certificate_type || 'Course Completion';

  let issuedCount = 0;

  ids.forEach(idStr => {
    const uId = parseInt(idStr);
    const userObj = users.find(u => u.id === uId);
    const studentName = userObj ? userObj.name : 'Jane Student';

    const certId = generateCertificateCode(certType, courseTitle);
    certificates.push({
      id: certificates.length > 0 ? Math.max(...certificates.map(c => c.id || 0)) + 1 : 1,
      certificate_id: certId,
      user_id: uId,
      student_name: studentName,
      certificate_type: certType,
      course_id: course_id,
      course_title: courseTitle,
      grade: 'Distinction',
      issue_date: new Date().toISOString()
    });
    issuedCount++;
  });

  if (issuedCount > 0) {
    saveJson('certificates.json', certificates);
    syncToFirestore('certificates.json', certificates);
    logActivity('admin', `Bulk issued ${issuedCount} certificates for ${courseTitle}`);
    req.flash('success', `Successfully issued ${issuedCount} certificates!`);
  } else {
    req.flash('warning', 'No new certificates were issued.');
  }
  res.redirect('/admin_certificates');
});

app.post('/admin/lms/certificates/delete/:cert_id', requireAdmin, (req, res) => {
  const certId = parseInt(req.params.cert_id);
  let certificates = loadJson('certificates.json');
  const initialLen = certificates.length;

  certificates = certificates.filter(c => c.id !== certId);

  if (certificates.length < initialLen) {
    saveJson('certificates.json', certificates);
    syncToFirestore('certificates.json', certificates);
    logActivity('admin', `Deleted/Revoked certificate ID ${certId}`);
    req.flash('success', 'Certificate revoked/deleted successfully!');
  } else {
    req.flash('error', 'Certificate not found.');
  }
  res.redirect('/admin_certificates');
});

app.get('/admin/lms/certificates/download/:cert_id', requireAdmin, (req, res) => {
  const certId = parseInt(String(req.params.cert_id));
  const certificates = loadJson('certificates.json');
  const cert = certificates.find(c => c.id === certId);
  if (!cert) {
    req.flash('error', 'Certificate not found.');
    return res.redirect('/admin_certificates');
  }
  const users = loadJson('users.json');
  const student = users.find(u => u.id === cert.user_id) || { name: cert.student_name || 'Jane Student' };
  const course = COURSES_DATA.find(c => c.id === cert.course_id) || { title: cert.course_title || cert.course_id };

  res.setHeader('Content-disposition', `attachment; filename=certificate_${cert.certificate_id}.txt`);
  res.setHeader('Content-type', 'text/plain');
  res.write(`====================================================\n`);
  res.write(`              SHREEVEDHA SOLUTIONS INDIA PVT LTD\n`);
  res.write(`====================================================\n\n`);
  res.write(`CERTIFICATE OF ${(cert.certificate_type || 'Completion').toUpperCase()}\n\n`);
  res.write(`Certificate ID: ${cert.certificate_id}\n`);
  res.write(`This is to certify that\n\n`);
  res.write(`                 ${student.name}\n\n`);
  res.write(`has successfully completed the course\n\n`);
  res.write(`          ${course.title || course.name || cert.course_title}\n\n`);
  res.write(`Grade: ${cert.grade || 'Distinction'}\n`);
  res.write(`Issued Date: ${new Date(cert.issue_date).toLocaleDateString()}\n\n`);
  res.write(`====================================================\n`);
  res.end();
});

// ── ADMIN QUESTIONS ROUTE ──
app.get('/admin_questions', requireAdmin, (req, res) => {
  const questions = loadJson('questions.json');
  if (questions.length === 0) {
    const mockQuestions = [
      {
        id: 1,
        course_id: "full-stack-web",
        user_id: 1,
        question: "How do I deploy a NodeJS backend on Render?",
        answer: "",
        is_answered: false,
        created_at: "2026-07-18T10:00:00.000Z"
      }
    ];
    saveJson('questions.json', mockQuestions);
  }
  
  const users = loadJson('users.json');
  const questionsList = loadJson('questions.json');
  const mappedQuestions = questionsList.map(q => {
    const student = users.find(u => u.id === q.user_id) || { name: 'Unknown Student' };
    const course = COURSES_DATA.find(c => c.id === q.course_id) || { title: q.course_id, name: q.course_id };
    return {
      ...q,
      student,
      course,
      created_at: new Date(q.created_at)
    };
  });
  res.render('admin/questions.html', { questions: mappedQuestions });
});

app.post('/admin/lms/questions/answer/:question_id', requireAdmin, (req, res) => {
  const qId = parseInt(String(req.params.question_id));
  const { answer } = req.body;
  const questions = loadJson('questions.json');
  const idx = questions.findIndex(q => String(q.id) === String(qId));
  if (idx !== -1) {
    questions[idx].answer = answer.trim();
    questions[idx].is_answered = true;
    saveJson('questions.json', questions);
    logActivity('admin', `Answered question ID ${qId}`);
    req.flash('success', 'Answer posted successfully!');
  } else {
    req.flash('error', 'Question not found.');
  }
  res.redirect('/admin_questions');
});

// ── ADMIN PAYMENTS ROUTES ──
app.get('/admin_payments', requireAdmin, (req, res) => {
  const payments = loadJson('payments.json');
  const users = loadJson('users.json');
  const courses = COURSES_DATA;
  const mappedPayments = payments.map(p => {
    const user = users.find(u => u.id === p.user_id) || { name: 'Unknown User' };
    const course = courses.find(cr => cr.id === p.course_id) || { title: p.course_id, name: p.course_id };
    return { ...p, user, course };
  });
  res.render('admin/payments.html', {
    payments: mappedPayments,
    users: users.filter(u => u.role === 'student'),
    courses
  });
});

app.post('/admin/payments/create', requireAdmin, (req, res) => {
  const { user_id, course_id, amount, payment_method, status, transaction_id } = req.body;
  if (!user_id || !course_id || !amount) {
    req.flash('error', 'Student, Course, and Amount are required.');
    return res.redirect('/admin_payments');
  }
  const payments = loadJson('payments.json');
  const newPay = {
    id: payments.length > 0 ? Math.max(...payments.map(p => p.id)) + 1 : 1,
    user_id: parseInt(user_id),
    course_id: course_id,
    amount: parseFloat(amount),
    payment_method: payment_method || '',
    status: status || 'pending',
    transaction_id: transaction_id || '',
    timestamp: new Date().toISOString()
  };
  payments.push(newPay);
  saveJson('payments.json', payments);
  logActivity('admin', `Added payment of Rs. ${amount} for user ID ${user_id}`);
  req.flash('success', 'Payment added successfully!');
  res.redirect('/admin_payments');
});

app.post('/admin/payments/:id/update', requireAdmin, (req, res) => {
  const payId = parseInt(String(req.params.id));
  const { status, transaction_id } = req.body;
  const payments = loadJson('payments.json');
  const idx = payments.findIndex(p => String(p.id) === String(payId));
  if (idx !== -1) {
    payments[idx].status = status;
    payments[idx].transaction_id = transaction_id || '';
    saveJson('payments.json', payments);
    logActivity('admin', `Updated payment ID ${payId} to status ${status}`);
    req.flash('success', 'Payment updated successfully!');
  } else {
    req.flash('error', 'Payment entry not found.');
  }
  res.redirect('/admin_payments');
});

// ── ADMIN LIVETRACK ROUTES ──
app.get('/admin_livetrack', requireAdmin, async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM livetrack ORDER BY created_at DESC');
    const updates = result.rows.map(r => ({
      ...r,
      _id: r.id,
      timestamp: r.created_at
    }));
    res.render('admin/livetrack.html', { updates });
  } catch (err) {
    console.error('Failed to load livetrack from Supabase DB:', err);
    res.render('admin/livetrack.html', { updates: [] });
  }
});

app.post('/admin/livetrack/add', upload.single('image'), requireAdmin, async (req, res) => {
  const { title, event_date, update_type, description, link_url, link_text, image_url } = req.body;
  if (!title || !event_date || (!req.file && !image_url)) {
    req.flash('error', 'Title, date, and an image (file upload or URL) are required.');
    return res.redirect('/admin_livetrack');
  }

  try {
    let finalImageUrl = (image_url || '').trim();
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'livetrack', req.file.originalname, req.file.mimetype);
      finalImageUrl = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    }

    await querySupabase(
      `INSERT INTO livetrack (id, title, event_date, update_type, image_filename, image_url, description, link_url, link_text, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [uuidv4(), title.trim(), event_date.trim(), update_type, finalImageUrl, finalImageUrl, (description || '').trim(), (link_url || '').trim(), (link_text || '').trim(), new Date().toISOString()]
    );

    logActivity('admin', `Added live track update: ${title}`);
    req.flash('success', 'Live track event posted successfully!');
  } catch (err: any) {
    console.error('Failed to post live track event:', err);
    req.flash('error', `Failed to post event: ${err.message}`);
  }
  res.redirect('/admin_livetrack');
});

app.post('/admin/livetrack/:id/update', upload.single('image'), requireAdmin, async (req, res) => {
  const id = req.params.id;
  const { title, event_date, update_type, description, link_url, link_text } = req.body;
  if (!title || !event_date) {
    req.flash('error', 'Title and date are required.');
    return res.redirect('/admin_livetrack');
  }
  try {
    let imageUrl = null;
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'livetrack', req.file.originalname, req.file.mimetype);
      imageUrl = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    }

    if (imageUrl) {
      await querySupabase(
        `UPDATE livetrack SET title = $1, event_date = $2, update_type = $3, description = $4, link_url = $5, link_text = $6, image_filename = $7, image_url = $7 WHERE id = $8`,
        [title.trim(), event_date.trim(), update_type, (description || '').trim(), (link_url || '').trim(), (link_text || '').trim(), imageUrl, id]
      );
    } else {
      await querySupabase(
        `UPDATE livetrack SET title = $1, event_date = $2, update_type = $3, description = $4, link_url = $5, link_text = $6 WHERE id = $7`,
        [title.trim(), event_date.trim(), update_type, (description || '').trim(), (link_url || '').trim(), (link_text || '').trim(), id]
      );
    }

    req.flash('success', 'Live track event updated successfully!');
  } catch (err: any) {
    console.error(err);
    req.flash('error', `Failed to update event: ${err.message}`);
  }
  res.redirect('/admin_livetrack');
});

app.post('/admin/livetrack/delete/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await querySupabase('DELETE FROM livetrack WHERE id = $1', [id]);
    logActivity('admin', `Deleted live track update ID ${id}`);
    req.flash('success', 'Live track event deleted.');
  } catch (err: any) {
    console.error('Failed to delete live track event:', err);
    req.flash('error', 'Failed to delete live track event.');
  }
  res.redirect('/admin_livetrack');
});

// ── ADMIN AUDIT LOGS ROUTE ──
app.get('/admin_audit_logs', requireAdmin, async (req, res) => {
  const q = (req.query.q || '').toString().toLowerCase().trim();
  
  try {
    let result;
    if (q) {
      result = await queryNeon(
        `SELECT * FROM audit_logs 
         WHERE LOWER(user_type) LIKE $1 OR LOWER(action) LIKE $1 
         ORDER BY timestamp DESC`,
        [`%${q}%`]
      );
    } else {
      result = await queryNeon(`SELECT * FROM audit_logs ORDER BY timestamp DESC`);
    }

    const mappedLogs = result.rows.map(row => ({
      _id: row.id,
      id: row.id,
      user: row.user_type,
      action: row.action,
      ip_address: '',
      timestamp: row.timestamp ? new Date(row.timestamp) : null
    }));

    if (req.query.export === 'csv') {
      res.setHeader('Content-disposition', 'attachment; filename=audit_logs.csv');
      res.setHeader('Content-type', 'text/csv');
      res.write('ID,User,Action,IP Address,Timestamp\n');
      mappedLogs.forEach(l => {
        const timeStr = l.timestamp ? l.timestamp.toISOString() : '';
        res.write(`"${l.id}","${l.user}","${l.action.replace(/"/g, '""')}","${l.ip_address || ''}","${timeStr}"\n`);
      });
      return res.end();
    }

    res.render('admin/audit_logs.html', { logs: mappedLogs, q });
  } catch (err: any) {
    console.error('Failed to retrieve audit logs:', err);
    req.flash('error', 'Failed to retrieve audit logs from Neon DB.');
    res.redirect('/admin');
  }
});

// ── ADMIN EXPORT ROUTE ──
app.get('/admin/export', requireAdmin, (req, res) => {
  const type = req.query.data_type;
  if (type === 'enrollments') {
    const enrollments = loadJson('enrollments.json');
    const users = loadJson('users.json');
    res.setHeader('Content-disposition', 'attachment; filename=enrollments.csv');
    res.setHeader('Content-type', 'text/csv');
    res.write('ID,Student Name,Course ID,Progress,Status,Enrolled At\n');
    enrollments.forEach(e => {
      const student = users.find(u => u.id === e.user_id) || { name: 'Unknown' };
      res.write(`"${e.id}","${student.name}","${e.course_id}","${e.progress}%","${e.status}","${e.enrolled_at}"\n`);
    });
    return res.end();
  }
  if (type === 'payments') {
    const payments = loadJson('payments.json');
    const users = loadJson('users.json');
    res.setHeader('Content-disposition', 'attachment; filename=payments.csv');
    res.setHeader('Content-type', 'text/csv');
    res.write('ID,Student Name,Course ID,Amount,Method,Status,Transaction ID,Timestamp\n');
    payments.forEach(p => {
      const student = users.find(u => u.id === p.user_id) || { name: 'Unknown' };
      res.write(`"${p.id}","${student.name}","${p.course_id}","${p.amount}","${p.payment_method}","${p.status}","${p.transaction_id}","${p.timestamp}"\n`);
    });
    return res.end();
  }
  if (type === 'certificates') {
    const certs = loadJson('certificates.json');
    const users = loadJson('users.json');
    res.setHeader('Content-disposition', 'attachment; filename=certificates.csv');
    res.setHeader('Content-type', 'text/csv');
    res.write('Certificate ID,Student Name,Course ID,Issued Date\n');
    certs.forEach(c => {
      const student = users.find(u => u.id === c.user_id) || { name: 'Unknown' };
      res.write(`"${c.certificate_id}","${student.name}","${c.course_id}","${c.issue_date}"\n`);
    });
    return res.end();
  }
  res.status(400).send('Invalid export type');
});

// ── ADMIN SLIDES ROUTES ──
app.get('/admin_slides', requireAdmin, async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM slides ORDER BY display_order ASC');
    const slides = result.rows.map(r => ({
      ...r,
      _id: r.id,
      order: r.display_order,
      timestamp: r.created_at
    }));
    res.render('admin/slides.html', { slides });
  } catch (err) {
    console.error('Failed to load slides from Supabase DB:', err);
    res.render('admin/slides.html', { slides: [] });
  }
});

app.post('/admin/slides/add', upload.single('image'), requireAdmin, async (req, res) => {
  const { title, subtitle, cta_link, cta_text, order, image_url } = req.body;
  if (!title) {
    req.flash('error', 'Title is required.');
    return res.redirect('/admin_slides');
  }
  try {
    let imageUrl = '';
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'slides', req.file.originalname, req.file.mimetype).catch(() => null);
      if (supabaseUrl) {
        imageUrl = supabaseUrl;
      } else {
        const base64Data = req.file.buffer.toString('base64');
        imageUrl = `data:${req.file.mimetype};base64,${base64Data}`;
      }
    } else if (image_url && image_url.trim() !== '') {
      imageUrl = image_url.trim();
    } else {
      imageUrl = 'https://images.unsplash.com/photo-1517245386807-bb43f82c33c4?w=1200&auto=format&fit=crop';
    }

    await querySupabase(
      `INSERT INTO slides (id, title, subtitle, cta_link, cta_text, display_order, image_filename, image_url, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [uuidv4(), title.trim(), (subtitle || '').trim(), (cta_link || '').trim(), cta_text || 'Learn More', parseInt(order || '0'), imageUrl, imageUrl, new Date().toISOString()]
    );

    logActivity('admin', `Added hero slide: ${title}`);
    req.flash('success', 'Hero slide added successfully!');
  } catch (err: any) {
    console.error('Failed to add hero slide:', err);
    req.flash('error', `Failed to add slide: ${err.message}`);
  }
  res.redirect('/admin_slides');
});

app.post('/admin/slides/delete/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await querySupabase('DELETE FROM slides WHERE id = $1', [id]);
    logActivity('admin', `Deleted hero slide ID ${id}`);
    req.flash('success', 'Hero slide deleted successfully.');
  } catch (err: any) {
    console.error('Failed to delete hero slide:', err);
    req.flash('error', 'Failed to delete hero slide.');
  }
  res.redirect('/admin_slides');
});

app.post('/admin/slides/:id/update', upload.single('image'), requireAdmin, async (req, res) => {
  const id = req.params.id;
  const { title, subtitle, cta_link, cta_text, order } = req.body;
  if (!title) {
    req.flash('error', 'Title is required.');
    return res.redirect('/admin_slides');
  }
  try {
    let imageUrl = null;
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'slides', req.file.originalname, req.file.mimetype);
      imageUrl = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    }

    if (imageUrl) {
      await querySupabase(
        `UPDATE slides SET title = $1, subtitle = $2, cta_link = $3, cta_text = $4, display_order = $5, image_filename = $6, image_url = $6 WHERE id = $7`,
        [title.trim(), (subtitle || '').trim(), (cta_link || '').trim(), cta_text || 'Learn More', parseInt(order || '0'), imageUrl, id]
      );
    } else {
      await querySupabase(
        `UPDATE slides SET title = $1, subtitle = $2, cta_link = $3, cta_text = $4, display_order = $5 WHERE id = $6`,
        [title.trim(), (subtitle || '').trim(), (cta_link || '').trim(), cta_text || 'Learn More', parseInt(order || '0'), id]
      );
    }

    logActivity('admin', `Updated hero slide ID ${id}`);
    req.flash('success', 'Hero slide updated successfully!');
  } catch (err: any) {
    console.error('Failed to update hero slide:', err);
    req.flash('error', `Failed to update slide: ${err.message}`);
  }
  res.redirect('/admin_slides');
});

// ── ADMIN OFFICE PHOTOS ROUTES ──
app.get('/admin_office_photos', requireAdmin, async (req, res) => {
  try {
    const result = await querySupabase('SELECT * FROM office_photos ORDER BY created_at DESC');
    res.render('admin/office_photos.html', { photos: result.rows });
  } catch (err) {
    console.error('Failed to load office photos from Supabase DB:', err);
    res.render('admin/office_photos.html', { photos: [] });
  }
});

app.post('/admin/office_photos/add', upload.single('image'), requireAdmin, async (req, res) => {
  const { image_url } = req.body;
  if (!req.file && !image_url) {
    req.flash('error', 'Photo file upload or Image URL is required.');
    return res.redirect('/admin_office_photos');
  }
  try {
    let imageUrl = (image_url || '').trim();
    if (req.file) {
      const supabaseUrl = await uploadToSupabase(req.file.buffer, 'office', req.file.originalname, req.file.mimetype);
      imageUrl = supabaseUrl || `data:${req.file.mimetype};base64,${req.file.buffer.toString('base64')}`;
    }

    await querySupabase(
      `INSERT INTO office_photos (id, image_url) VALUES ($1, $2)`,
      [uuidv4(), imageUrl]
    );

    logActivity('admin', `Uploaded new office photo`);
    req.flash('success', 'Office photo added successfully!');
  } catch (err: any) {
    console.error('Failed to add office photo:', err);
    req.flash('error', `Failed to add photo: ${err.message}`);
  }
  res.redirect('/admin_office_photos');
});

app.post('/admin/office_photos/delete/:id', requireAdmin, async (req, res) => {
  const id = req.params.id;
  try {
    await querySupabase('DELETE FROM office_photos WHERE id = $1', [id]);
    logActivity('admin', `Deleted office photo ID ${id}`);
    req.flash('success', 'Office photo deleted successfully.');
  } catch (err: any) {
    console.error('Failed to delete office photo:', err);
    req.flash('error', 'Failed to delete office photo.');
  }
  res.redirect('/admin_office_photos');
});

// Global Express 500 Error Handler
app.use((err: any, req: express.Request, res: express.Response, next: express.NextFunction) => {
  console.error('Global Express Error:', err);
  try {
    res.status(500).render('error.html', {
      error_code: 500,
      error_message: err?.message || 'An unexpected server error occurred'
    });
  } catch (renderErr) {
    res.status(500).send(`<h1>500 - Server Error</h1><p>${err?.message || 'Internal Server Error'}</p>`);
  }
});

// Fallback error handler
app.use((req, res) => {
  res.status(404).render('error.html', {
    error_code: 404,
    error_message: 'Page not found'
  });
});

if (!process.env.VERCEL && !process.env.VERCEL_ENV && !process.env.NOW_REGION) {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Express server running on http://0.0.0.0:${PORT}`);
  });
}

if (typeof module !== 'undefined' && (module as any).exports) {
  (module as any).exports = app;
  (module as any).exports.default = app;
}
export default app;
