// app.js — XSS (Q1) + CSP nonce (Q2) + CSP nonce+hash (Q3)
const express = require('express');
const path = require('path');
const helmet = require('helmet');
const crypto = require('crypto');
const sanitizeHtml = require('sanitize-html');

const app = express();

// -------------------- Config Express --------------------
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

// -------------------- Q3 : contenu du script autorisé par HASH --------------------
// ⚠️ Doit être EXACTEMENT identique à celui que tu mettras dans <script>…</script> (index.ejs)
// (même guillemets, même point-virgule, pas d’espace ni retour superflu)
const HASHED_INLINE_SCRIPT = "console.log('HASH OK');";
const HASH_BASE64 = crypto.createHash('sha256').update(HASHED_INLINE_SCRIPT).digest('base64'); // ex: DSxOV4...

// -------------------- Q2 : Nonce par requête (AVANT Helmet & routes) --------------------
app.use((req, res, next) => {
  res.locals.cspNonce = crypto.randomBytes(16).toString('base64'); // nonce par requête
  next();
});

// -------------------- Q2+Q3 : Helmet + CSP (nonce + hash) --------------------
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          // Q2 : autoriser les scripts inline portant CE nonce
          (req, res) => `'nonce-${res.locals.cspNonce}'`,
          // Q3 : autoriser UN script inline dont le contenu exact matche ce hash
          `'sha256-${HASH_BASE64}'`,
        ],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
      },
    },
  })
);

// -------------------- Routes --------------------

// Accueil : on passe le nonce et le code "hashé" à la vue (pratique pour l'afficher exactement)
app.get('/', (req, res) => {
  res.render('index', {
    cspNonce: res.locals.cspNonce,
    hashScript: HASHED_INLINE_SCRIPT, // optionnel : si tu veux l'injecter tel quel via EJS
  });
});

// ❌ Q1 VULNÉRABLE : réinjecte l'entrée telle quelle (template avec <%- userInput %>)
app.post('/submit-unsafe', (req, res) => {
  const userInput = req.body.text || '';
  res.render('result-unsafe', { userInput });
});

// ✅ Q1 SAFE #1 : échappement EJS (<%= ... %>)
app.post('/submit-safe-ejs', (req, res) => {
  const userInput = req.body.text || '';
  res.render('result-safe-ejs', { userInput });
});

// ✅ Q1 SAFE #2 : sanitize côté serveur
app.post('/submit-safe-sanitize', (req, res) => {
  const userInput = req.body.text || '';
  const cleaned = sanitizeHtml(userInput, { allowedTags: [], allowedAttributes: {} });
  res.render('result-safe-sanitize', { userInput: cleaned });
});

// ---- Liens GET 1-clic (mêmes rendus) ----
app.get('/echo-unsafe', (req, res) => {
  res.render('result-unsafe', { userInput: req.query.q || '' });
});
app.get('/echo-safe-ejs', (req, res) => {
  res.render('result-safe-ejs', { userInput: req.query.q || '' });
});
app.get('/echo-safe-sanitize', (req, res) => {
  res.render('result-safe-sanitize', { userInput: req.query.q || '' });
});

// (option) Beacon d’exfiltration
app.get('/beacon', (req, res) => {
  console.log('Exfil:', req.query.data);
  res.sendStatus(204);
});

// -------------------- Serveur --------------------
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Demo on http://localhost:${PORT}`);
  console.log('Liens 1-clic :');
  console.log(`  UNSAFE    : http://localhost:${PORT}/echo-unsafe?q=%3Cscript%3Ealert('XSS')%3C%2Fscript%3E`);
  console.log(`  SAFE EJS  : http://localhost:${PORT}/echo-safe-ejs?q=%3Cscript%3Ealert('XSS')%3C%2Fscript%3E`);
  console.log(`  SAFE San  : http://localhost:${PORT}/echo-safe-sanitize?q=%3Cscript%3Ealert('XSS')%3C%2Fscript%3E`);
});
