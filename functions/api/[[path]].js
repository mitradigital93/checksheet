// Backend Cloudflare Pages Functions + D1 (binding: DB). Opsional env: INVITE_CODE
const J=(d,s=200,h={})=>new Response(JSON.stringify(d),{status:s,headers:{'content-type':'application/json','cache-control':'no-store',...h}});
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const hex=n=>Array.from(crypto.getRandomValues(new Uint8Array(n)),x=>x.toString(16).padStart(2,'0')).join('');
async function hash(pw,saltB64){
  const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
  const salt=Uint8Array.from(atob(saltB64),c=>c.charCodeAt(0));
  return b64(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:100000},k,256));
}
const MAXAGE=60*60*24*30;
const cookie=(t,age)=>`sid=${t}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${age}`;
async function startSession(db,uid){
  const t=hex(32);
  await db.prepare('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)').bind(t,uid,Date.now()+MAXAGE*1000).run();
  return t;
}
const getSid=r=>(r.headers.get('cookie')||'').match(/(?:^|;\s*)sid=([a-f0-9]+)/)?.[1];
async function auth(r,db){
  const t=getSid(r); if(!t) return null;
  return await db.prepare('SELECT u.id,u.username,u.mark_missed FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?').bind(t,Date.now()).first();
}
const int=(v,min,max)=>{v=Number(v);return Number.isInteger(v)&&v>=min&&v<=max?v:null};
// Batas percobaan: 5 gagal -> terkunci 15 menit
const LIM=5,LOCK=15*60000;
async function locked(db,k){const r=await db.prepare('SELECT locked_until FROM login_attempts WHERE key=?').bind(k).first();return r&&r.locked_until>Date.now()?Math.ceil((r.locked_until-Date.now())/60000):0}
async function fail(db,k){
  const n=Date.now(),r=await db.prepare('SELECT fails,last FROM login_attempts WHERE key=?').bind(k).first();
  const f=(r&&r.last>n-LOCK?r.fails:0)+1,lock=f>=LIM;
  await db.prepare('INSERT INTO login_attempts(key,fails,locked_until,last) VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET fails=excluded.fails,locked_until=excluded.locked_until,last=excluded.last').bind(k,lock?0:f,lock?n+LOCK:0,n).run();
  await db.prepare('DELETE FROM login_attempts WHERE last<?').bind(n-86400000).run();
}
const clear=(db,k)=>db.prepare('DELETE FROM login_attempts WHERE key=?').bind(k).run();
const tooMany=m=>J({error:`Terlalu banyak percobaan. Coba lagi dalam ${m} menit.`},429);

export async function onRequest({request:req,env,params}){
  const p=[].concat(params.path||[]), m=req.method, db=env.DB;
  const route=p[0], id=p[1];
  try{
    const body=(m==='POST'||m==='PUT')?await req.json().catch(()=>({})):{};

    if(route==='me'&&m==='GET'){
      const u=await auth(req,db);
      return J({user:u,invite_required:!!env.INVITE_CODE});
    }
    if(route==='register'&&m==='POST'){
      const un=String(body.username||'').trim().toLowerCase(), pw=String(body.password||'');
      if(env.INVITE_CODE&&body.invite!==env.INVITE_CODE) return J({error:'Kode undangan salah'},403);
      if(!/^[a-z0-9_]{3,20}$/.test(un)) return J({error:'Username 3–20 karakter: huruf kecil, angka, atau _'},400);
      if(pw.length<6||pw.length>100) return J({error:'Password minimal 6 karakter'},400);
      if(await db.prepare('SELECT 1 FROM users WHERE username=?').bind(un).first()) return J({error:'Username sudah dipakai'},409);
      const salt=b64(crypto.getRandomValues(new Uint8Array(16)));
      const r=await db.prepare('INSERT INTO users(username,salt,pass_hash,created_at) VALUES(?,?,?,?)').bind(un,salt,await hash(pw,salt),Date.now()).run();
      const uid=r.meta.last_row_id, t=await startSession(db,uid);
      return J({user:{id:uid,username:un,mark_missed:0}},200,{'set-cookie':cookie(t,MAXAGE)});
    }
    if(route==='login'&&m==='POST'){
      const un=String(body.username||'').trim().toLowerCase(), pw=String(body.password||'');
      const k=un+'|'+(req.headers.get('cf-connecting-ip')||'x'), lk=await locked(db,k);
      if(lk) return tooMany(lk);
      const u=await db.prepare('SELECT * FROM users WHERE username=?').bind(un).first();
      if(!u||await hash(pw,u.salt)!==u.pass_hash){await fail(db,k);return J({error:'Username atau password salah'},401);}
      await clear(db,k);
      const t=await startSession(db,u.id);
      return J({user:{id:u.id,username:u.username,mark_missed:u.mark_missed}},200,{'set-cookie':cookie(t,MAXAGE)});
    }
    if(route==='logout'&&m==='POST'){
      const t=getSid(req); if(t) await db.prepare('DELETE FROM sessions WHERE token=?').bind(t).run();
      return J({ok:1},200,{'set-cookie':cookie('',0)});
    }

    const u=await auth(req,db);
    if(!u) return J({error:'Belum login'},401);

    if(route==='settings'&&m==='PUT'){
      await db.prepare('UPDATE users SET mark_missed=? WHERE id=?').bind(body.mark_missed?1:0,u.id).run();
      return J({ok:1});
    }
    if(route==='password'&&m==='POST'){
      const k='pw|'+u.id, lk=await locked(db,k); if(lk) return tooMany(lk);
      const np=String(body.new||'');
      if(np.length<6||np.length>100) return J({error:'Password baru minimal 6 karakter'},400);
      const r=await db.prepare('SELECT salt,pass_hash FROM users WHERE id=?').bind(u.id).first();
      if(await hash(String(body.old||''),r.salt)!==r.pass_hash){await fail(db,k);return J({error:'Password lama salah'},403);}
      await clear(db,k);
      const salt=b64(crypto.getRandomValues(new Uint8Array(16)));
      await db.batch([
        db.prepare('UPDATE users SET salt=?,pass_hash=? WHERE id=?').bind(salt,await hash(np,salt),u.id),
        db.prepare('DELETE FROM sessions WHERE user_id=? AND token!=?').bind(u.id,getSid(req))]);
      return J({ok:1});
    }
    if(route==='streaks'&&m==='GET'){
      const today=new URL(req.url).searchParams.get('today')||'';
      if(!/^\d{4}-\d{2}-\d{2}$/.test(today)) return J({error:'Tanggal salah'},400);
      const r=await db.prepare('SELECT e.activity_id id,e.date,e.value,a.type,a.target FROM entries e JOIN activities a ON a.id=e.activity_id WHERE e.user_id=? ORDER BY e.activity_id,e.date').bind(u.id).all();
      const dn=s=>Date.UTC(+s.slice(0,4),+s.slice(5,7)-1,+s.slice(8))/864e5, by={};
      for(const x of r.results) if(x.type==='count'?x.value>=x.target:x.value>0) (by[x.id]??=[]).push(dn(x.date));
      const t=dn(today), out={};
      for(const id in by){
        const ds=by[id]; let best=1,run=1;
        for(let i=1;i<ds.length;i++){run=ds[i]-ds[i-1]===1?run+1:1; if(run>best)best=run;}
        const set=new Set(ds); let d=set.has(t)?t:t-1,cur=0;
        while(set.has(d)){cur++;d--;}
        out[id]={cur,best};
      }
      return J({streaks:out});
    }

    if(route==='activities'){
      if(m==='GET'){
        const r=await db.prepare('SELECT id,name,time_label,type,target,archived,start_date FROM activities WHERE user_id=? ORDER BY time_label,id').bind(u.id).all();
        return J({activities:r.results});
      }
      if(m==='PUT'&&'archived' in body){
        await db.prepare('UPDATE activities SET archived=? WHERE id=? AND user_id=?').bind(body.archived?1:0,id,u.id).run();
        return J({ok:1});
      }
      if(m==='POST'||m==='PUT'){
        const name=String(body.name||'').trim().slice(0,60), tl=String(body.time_label||'').trim().slice(0,40);
        if(!name) return J({error:'Nama kegiatan wajib diisi'},400);
        if(m==='POST'){
          const type=body.type==='count'?'count':'check';
          const target=type==='count'?int(body.target,1,10000000):0;
          if(target===null) return J({error:'Target harus angka 1 atau lebih'},400);
          const r=await db.prepare('INSERT INTO activities(user_id,name,time_label,type,target,start_date) VALUES(?,?,?,?,?,?)').bind(u.id,name,type==='check'?tl:'',type,target,/^\d{4}-\d{2}-\d{2}$/.test(body.start)?body.start:'').run();
          return J({id:r.meta.last_row_id});
        }
        const a=await db.prepare('SELECT type FROM activities WHERE id=? AND user_id=?').bind(id,u.id).first();
        if(!a) return J({error:'Tidak ditemukan'},404);
        const target=a.type==='count'?int(body.target,1,10000000):0;
        if(target===null) return J({error:'Target harus angka 1 atau lebih'},400);
        await db.prepare('UPDATE activities SET name=?,time_label=?,target=? WHERE id=? AND user_id=?').bind(name,a.type==='check'?tl:'',target,id,u.id).run();
        return J({ok:1});
      }
      if(m==='DELETE'){
        await db.batch([
          db.prepare('DELETE FROM entries WHERE activity_id=? AND user_id=?').bind(id,u.id),
          db.prepare('DELETE FROM activities WHERE id=? AND user_id=?').bind(id,u.id)]);
        return J({ok:1});
      }
    }

    if(route==='entries'){
      if(m==='GET'){
        const mo=new URL(req.url).searchParams.get('month')||'';
        if(!/^\d{4}-\d{2}$/.test(mo)) return J({error:'Format bulan salah'},400);
        const r=await db.prepare('SELECT activity_id,date,value FROM entries WHERE user_id=? AND date LIKE ?').bind(u.id,mo+'-%').all();
        return J({entries:r.results});
      }
      if(m==='PUT'){
        const v=int(body.value,0,10000000), d=String(body.date||''), aid=int(body.activity_id,1,1e12);
        if(v===null||aid===null||!/^\d{4}-\d{2}-\d{2}$/.test(d)) return J({error:'Data tidak valid'},400);
        if(!await db.prepare('SELECT 1 FROM activities WHERE id=? AND user_id=?').bind(aid,u.id).first()) return J({error:'Kegiatan tidak ditemukan'},404);
        if(v===0) await db.prepare('DELETE FROM entries WHERE activity_id=? AND date=? AND user_id=?').bind(aid,d,u.id).run();
        else await db.prepare('INSERT INTO entries(user_id,activity_id,date,value) VALUES(?,?,?,?) ON CONFLICT(activity_id,date) DO UPDATE SET value=excluded.value').bind(u.id,aid,d,v).run();
        return J({ok:1});
      }
    }
    return J({error:'Tidak ditemukan'},404);
  }catch(e){
    return J({error:'Kesalahan server: '+(e&&e.message?e.message:e)},500);
  }
}
