import os, sqlite3, secrets, json, urllib.request
from flask import Flask, request, session, redirect, render_template_string, abort
from werkzeug.security import generate_password_hash, check_password_hash
app=Flask(__name__); app.secret_key=os.environ['SECRET_KEY']; app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',SESSION_COOKIE_SECURE=os.getenv('HTTPS')=='1')
def db():
 c=sqlite3.connect(os.getenv('DB_PATH','spacecraft.db')); c.row_factory=sqlite3.Row; return c
def query(sql,args=()):
 with db() as c:return c.execute(sql,args).fetchall()
def write(sql,args=()):
 with db() as c:c.execute(sql,args)
with db() as c:
 c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT UNIQUE,password TEXT,admin INTEGER DEFAULT 0,points INTEGER DEFAULT 0);CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,name TEXT,price INTEGER,description TEXT);CREATE TABLE IF NOT EXISTS coupons(code TEXT PRIMARY KEY,discount INTEGER);CREATE TABLE IF NOT EXISTS news(id INTEGER PRIMARY KEY,title TEXT,body TEXT);CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY,user INTEGER,body TEXT,status TEXT DEFAULT 'Aberto',reply TEXT DEFAULT '');CREATE TABLE IF NOT EXISTS sales(id INTEGER PRIMARY KEY,user INTEGER,product INTEGER,total INTEGER,status TEXT);''')
 if os.getenv('ADMIN_PASSWORD') and os.getenv('ADMIN_NAME'):c.execute('INSERT OR IGNORE INTO users(name,password,admin) VALUES(?,?,1)',(os.environ['ADMIN_NAME'],generate_password_hash(os.environ['ADMIN_PASSWORD'])))
def settings():return dict((r['key'],r['value']) for r in query('SELECT * FROM settings'))
def user():
 r=query('SELECT * FROM users WHERE id=?',(session.get('uid'),));return r[0] if r else None
@app.before_request
def protect():
 if 'csrf' not in session:session['csrf']=secrets.token_hex(32)
 if request.method=='POST' and not secrets.compare_digest(request.form.get('csrf',''),session['csrf']):abort(403)
@app.route('/status')
def status():
 ip=settings().get('ip','')
 if not ip:return {'label':'IP não configurado','online':None}
 try:
  from urllib.parse import quote
  with urllib.request.urlopen('https://api.mcsrvstat.us/3/'+quote(ip,safe=''),timeout=5) as r:d=json.load(r)
  return {'label':'Online' if d.get('online') else 'Offline','online':d.get('players',{}).get('online') if d.get('online') else None}
 except Exception:return {'label':'Status indisponível','online':None}
@app.route('/action',methods=['POST'])
def action():
 f=request.form; a=f.get('action'); u=user()
 if a in ('login','register'):
  name=f.get('name','').strip(); pw=f.get('password','')
  if a=='register':
   if not 3<=len(name)<=32 or not 8<=len(pw)<=128:return 'Nome ou senha inválidos',400
   try:write('INSERT INTO users(name,password) VALUES(?,?)',(name,generate_password_hash(pw)))
   except sqlite3.IntegrityError:return 'Nome já utilizado',409
  rows=query('SELECT * FROM users WHERE name=?',(name,))
  if not rows or not check_password_hash(rows[0]['password'],pw):return 'Credenciais inválidas',401
  session.clear();session['uid']=rows[0]['id'];return redirect('/')
 if a=='logout':session.clear();return redirect('/')
 if not u:abort(401)
 if a=='ticket':write('INSERT INTO tickets(user,body) VALUES(?,?)',(u['id'],f['body'][:4000]));return redirect('/#suporte')
 if a=='checkout':
  p=query('SELECT * FROM products WHERE id=?',(f['id'],))
  if not p:abort(404)
  discount=query('SELECT discount FROM coupons WHERE code=?',(f.get('coupon','').upper(),))
  total=p[0]['price']*(100-(discount[0]['discount'] if discount else 0))//100
  return render_template_string('<h1>Resumo do pedido</h1><p>{{name}} — R$ {{price}}</p><p>Pagamento indisponível: provedor ainda não configurado. Nenhuma cobrança realizada.</p><a href="/">Voltar</a>',name=p[0]['name'],price=f'{total/100:.2f}')
 if not u['admin']:abort(403)
 try:
  if a=='settings':
   for k in ('ip','discord','modes','rules'):write('INSERT OR REPLACE INTO settings VALUES(?,?)',(k,f.get(k,'')))
  elif a=='product':write('INSERT INTO products(name,price,description) VALUES(?,?,?)',(f['name'],max(0,round(float(f['price'])*100)),f['description']))
  elif a=='delete_product':write('DELETE FROM products WHERE id=?',(f['id'],))
  elif a=='price':write('UPDATE products SET price=? WHERE id=?',(max(0,round(float(f['price'])*100)),f['id']))
  elif a=='coupon':write('INSERT OR REPLACE INTO coupons VALUES(?,?)',(f['code'].upper(),min(100,max(0,int(f['discount'])))))
  elif a=='news':write('INSERT INTO news(title,body) VALUES(?,?)',(f['title'],f['body']))
  elif a=='reply':write('UPDATE tickets SET reply=?,status=? WHERE id=?',(f['reply'],f['status'],f['id']))
  elif a=='points':write('UPDATE users SET points=? WHERE id=?',(int(f['points']),f['id']))
  else:abort(400)
 except (ValueError,KeyError):abort(400)
 return redirect('/admin')
@app.route('/')
@app.route('/admin')
def home():
 u=user(); admin=request.path=='/admin'
 if admin and (not u or not u['admin']):abort(403)
 return render_template_string(open('site.html').read(),u=u,admin=admin,s=settings(),products=query('SELECT * FROM products'),news=query('SELECT * FROM news ORDER BY id DESC'),players=query('SELECT id,name,points FROM users ORDER BY points DESC'),tickets=query('SELECT * FROM tickets' if admin else 'SELECT * FROM tickets WHERE user=?',() if admin else (u['id'] if u else -1,)),sales=query('SELECT * FROM sales') if admin else [],coupons=query('SELECT * FROM coupons') if admin else [])
if __name__=='__main__':app.run(host='127.0.0.1',port=8000)
