// Legacy Express server (inert fixture).
const express = require('express');
const app = express();
app.get('/api/products', (req, res) => res.json([]));
app.post('/api/orders', (req, res) => res.json({}));
router.delete('/api/orders/:id', (req, res) => res.json({}));
