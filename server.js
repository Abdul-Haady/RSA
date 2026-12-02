const http=require("http"),fs=require("fs"),path=require("path"),{spawn}=require("child_process");
const ROOT=__dirname, FRONT=path.join(ROOT,"frontend"), PORT=Number(process.env.PORT||3000), HOST="127.0.0.1";
const MIME={".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".js":"text/javascript; charset=utf-8"};
function send(res,status,obj){res.writeHead(status,{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"});res.end(JSON.stringify(obj));}
function run(exe,args=[]){return new Promise((resolve,reject)=>{const file=path.join(ROOT,"backend",exe);if(!fs.existsSync(file))return reject(new Error(`${exe} is missing. Compile the C++ adapter; see README.md.`));const p=spawn(file,args.map(String),{cwd:path.join(ROOT,"backend"),windowsHide:true});let out="",err="";p.stdout.on("data",x=>out+=x);p.stderr.on("data",x=>err+=x);p.on("error",e=>reject(new Error(e.message)));p.on("close",c=>c===0?resolve(out.trim()):reject(new Error(err.trim()||`${exe} exited with code ${c}`)));});}
function body(req){return new Promise((resolve,reject)=>{let s="";req.on("data",c=>{s+=c;if(s.length>100000)reject(new Error("Request too large."));});req.on("end",()=>{try{resolve(JSON.parse(s||"{}"));}catch{reject(new Error("Invalid JSON."));}});});}
const server=http.createServer(async(req,res)=>{
 const u=new URL(req.url,`http://${HOST}:${PORT}`);
 if(req.method==="GET"&&u.pathname==="/api/health")return send(res,200,{ok:true,cli:fs.existsSync(path.join(ROOT,"backend","rsa_cli.exe")),attack:fs.existsSync(path.join(ROOT,"backend","break_key.exe"))});
 if(req.method==="POST"&&u.pathname.startsWith("/api/"))try{
  const b=await body(req);let out;
  if(u.pathname==="/api/keygen"){out=await run("rsa_cli.exe",["keygen",b.p,b.q,b.e]);const[n,phi,d,k]=out.split("|");return send(res,200,{ok:true,n,phi,d,k:Number(k)});}
  if(u.pathname==="/api/encrypt-text"){out=await run("rsa_cli.exe",["encrypt-text",b.n,b.e,b.text]);return send(res,200,{ok:true,ciphertext:out});}
  if(u.pathname==="/api/decrypt-text"){out=await run("rsa_cli.exe",["decrypt-text",b.n,b.d,b.blocks]);return send(res,200,{ok:true,plaintext:out});}
  if(u.pathname==="/api/encrypt"){out=await run("rsa_cli.exe",["encrypt",b.n,b.e,b.message]);return send(res,200,{ok:true,ciphertext:out});}
  if(u.pathname==="/api/decrypt"){out=await run("rsa_cli.exe",["decrypt",b.n,b.d,b.ciphertext]);return send(res,200,{ok:true,plaintext:out});}
  if(u.pathname==="/api/exp-trace"){
   out=await run("rsa_cli.exe",["trace",b.base,b.exponent,b.modulus]);
   const rows=out.split("\n").map(line=>{const[i,bit,power,accumulator]=line.split("|");return{i:Number(i),bit:Number(bit),power,accumulator};});
   return send(res,200,{ok:true,rows});
  }
  if(u.pathname==="/api/attack"){
  out=await run("break_key.exe");

  const lines=out.split("\n");

  const getValue=(prefix)=>{
    const line=lines.find(x=>x.startsWith(prefix));
    return line ? line.slice(line.indexOf("=")+1).trim() : "";
  };

  return send(res,200,{
    ok:true,
    p:getValue("p ="),
    q:getValue("q ="),
    d:getValue("Private key: d ="),
    message:getValue("Decrypted message:")
  });
}
  return send(res,404,{ok:false,error:"Unknown endpoint."});
 }catch(e){return send(res,400,{ok:false,error:e.message});}
 if(req.method!=="GET"&&req.method!=="HEAD"){res.writeHead(405);return res.end();}
 const reqPath=decodeURIComponent(u.pathname==="/" ? "/index.html":u.pathname), file=path.normalize(path.join(FRONT,reqPath));
 if(!file.startsWith(FRONT)){res.writeHead(403);return res.end("Forbidden");}
 fs.readFile(file,(e,data)=>{if(e){res.writeHead(404);return res.end("Not found");}res.writeHead(200,{"Content-Type":MIME[path.extname(file)]||"application/octet-stream"});res.end(req.method==="HEAD"?undefined:data);});
});
server.listen(PORT,HOST,()=>console.log(`RSA Studio running at http://${HOST}:${PORT}`));
