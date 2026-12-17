// Também carregado pela página para o fallback sem Worker.
async function streamSha256(file, onProgress, signal){
  const hasher = self.sha256.create();
  const chunk = 4 * 1024 * 1024;
  for(let start=0; start<file.size; start+=chunk){
    signal?.throwIfAborted();
    const end = Math.min(start+chunk, file.size);
    const buffer = await file.slice(start,end).arrayBuffer();
    signal?.throwIfAborted();
    hasher.update(new Uint8Array(buffer));
    onProgress?.(end/file.size, end);
    if(signal && end % (4*chunk)===0) await new Promise(resolve=>setTimeout(resolve,0));
  }
  signal?.throwIfAborted();
  return hasher.hex();
}

if(typeof importScripts==='function'){
  importScripts('sha256.min.js');
  self.onmessage = async ({data:file})=>{
    try{
      const hash = await streamSha256(file, (progress,bytes)=>self.postMessage({progress,bytes}));
      self.postMessage({hash});
    }catch(err){
      self.postMessage({error:err.message});
    }
  };
}
