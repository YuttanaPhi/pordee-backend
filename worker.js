import {createRemoteJWKSet,jwtVerify} from 'jose'

const clientId='909104036812-4c9qhtovqrles8drd6b1e6trl5ldmd21.apps.googleusercontent.com'
const keys=createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'))
const cookie=(name,value,seconds)=>'__Host-'+name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+seconds
async function userFromRequest(req){
 const token=(req.headers.get('cookie')||'').split(/; */).find(x=>x.startsWith('__Host-session='))?.split('=')[1]
 if(!token || token.length>3800) return null
 try { const {payload}=await jwtVerify(token,keys,{issuer:['https://accounts.google.com','accounts.google.com'],audience:clientId,algorithms:['RS256'],requiredClaims:['exp','sub','iat']}); return payload.email && payload.email_verified===true ? payload : null } catch { return null }
}
export default {
 async fetch(req,env){
  const url=new URL(req.url)
  if(!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req)
  const headers=new Headers({'Cache-Control':'private, no-store'})
  const reply=(body,status=200)=>Response.json(body,{headers,status})
  const read=name=>(req.headers.get('cookie')||'').split(/; */).find(x=>x.startsWith('__Host-'+name+'='))?.split('=')[1]
  const post=req.method==='POST'
  if(post && req.headers.get('Origin')!==url.origin)return reply(null,403)
  if(post && url.pathname==='/api/logout'){
    headers.append('Set-Cookie',cookie('session','',0))
    return reply(null)
  }
  if(url.pathname==='/api/data'){
    const user=await userFromRequest(req)
    if(!user || !env.pordee_db) return reply(null,401)
    if(req.method==='GET'){
      const row=await env.pordee_db.prepare('SELECT data, updated_at FROM user_data WHERE user_id=?').bind(user.sub).first()
      return reply(row ? {data:JSON.parse(row.data),updatedAt:row.updated_at} : {data:null})
    }
    if(req.method==='PUT'){
      const body=await req.json()
      if(!body?.data || typeof body.data!=='object') return reply({error:'invalid_data'},400)
      await env.pordee_db.prepare('INSERT INTO user_data(user_id,email,data,updated_at) VALUES(?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET email=excluded.email,data=excluded.data,updated_at=CURRENT_TIMESTAMP').bind(user.sub,user.email,JSON.stringify(body.data)).run()
      return reply({ok:true})
    }
    return reply(null,405)
  }
  const login=post && url.pathname==='/api/google'
  if(!login && !(req.method==='GET' && url.pathname==='/api/session'))return reply(null,404)
  try{
    const token=login?(await req.json()).credential:read('session')
    if(!token || token.length>3800)throw Error()
    const {payload:p}=await jwtVerify(token,keys,{issuer:['https://accounts.google.com','accounts.google.com'],audience:clientId,algorithms:['RS256'],requiredClaims:['exp','sub','iat']})
    if(!p.email || p.email_verified!==true)throw Error()
    if(login){
      if(!p.nonce || p.nonce!==read('nonce'))throw Error()
      headers.append('Set-Cookie',cookie('nonce','',0))
      headers.append('Set-Cookie',cookie('session',token,p.exp-Math.floor(Date.now()/1000)))
    }
    return reply({id:p.sub,email:p.email,expires:p.exp})
  }catch{
    if(login)return reply(null,401)
    const nonce=crypto.randomUUID()
    headers.append('Set-Cookie',cookie('nonce',nonce,600))
    return reply({clientId,nonce})
  }
 }
}
