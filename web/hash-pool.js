// Uma fila para todas as entradas da sessão, inclusive seleções simultâneas.
class HashPool {
  #queue = [];
  #session = new AbortController();
  #active = 0;
  #limit;
  #scheduled = false;

  constructor(limit=1){
    this.setLimit(limit);
  }

  setLimit(limit){
    if(limit!==1 && limit!==2) throw new RangeError('Escolha 1 ou 2 hashes simultâneos');
    this.#limit = limit;
    this.#pump();
  }

  submit(priority, start){
    const promise = new Promise((resolve, reject)=>{
      this.#queue.push({priority, start, resolve, reject});
    });
    // Agrupa submissões no mesmo turno e ordena só uma vez, antes de liberar vagas.
    if(!this.#scheduled){
      this.#scheduled = true;
      queueMicrotask(()=>{
        this.#queue.sort((a,b)=>byScanPriority(a.priority,b.priority));
        this.#scheduled = false;
        this.#pump();
      });
    }
    return promise;
  }

  clear(){
    const session = this.#session;
    this.#session = new AbortController();
    const queued = this.#queue.splice(0);
    session.abort();
    for(const job of queued) job.reject(session.signal.reason);
  }

  #pump(){
    while(!this.#scheduled && this.#active<this.#limit && this.#queue.length){
      this.#run(this.#queue.shift(), this.#session.signal);
    }
  }

  async #run(job, signal){
    this.#active++;
    const cancel = ()=>job.reject(signal.reason);
    signal.addEventListener('abort', cancel, {once:true});
    try{
      job.resolve(await job.start(signal));
    }catch(error){
      job.reject(error);
    }finally{
      // Uma leitura nativa ou WebCrypto já iniciada ainda pode estar em execução
      // depois de limpar a bandeja. Devolva a vaga apenas quando ela encerrar.
      signal.removeEventListener('abort', cancel);
      this.#active--;
      queueMicrotask(()=>this.#pump());
    }
  }
}

async function computeSha256(file, onProgress, signal=new AbortController().signal){
  signal.throwIfAborted();
  if(file.size < 50 * 1024 * 1024){
    try{
      const buf = await file.arrayBuffer();
      signal.throwIfAborted();
      const hashBuf = await crypto.subtle.digest('SHA-256', buf);
      signal.throwIfAborted();
      onProgress?.(1, file.size);
      return Array.from(new Uint8Array(hashBuf), b=>b.toString(16).padStart(2,'0')).join('');
    }catch(error){
      signal.throwIfAborted();
      console.warn('Web Crypto falhou, usando streaming', error);
    }
  }
  if(window.Worker){
    try{
      return await hashInWorker(file, onProgress, signal);
    }catch(error){
      signal.throwIfAborted();
      console.warn('Worker indisponível, usando streaming na página', error);
    }
  }
  return streamSha256(file, onProgress, signal);
}

function hashInWorker(file, onProgress, signal){
  signal.throwIfAborted();
  const worker = new Worker('hash-worker.js');
  let cancel;
  return new Promise((resolve,reject)=>{
    cancel = ()=>reject(signal.reason);
    signal.addEventListener('abort', cancel, {once:true});
    worker.onerror = e=>reject(new Error(e.message));
    worker.onmessageerror = ()=>reject(new Error('Resposta de hash inválida'));
    worker.onmessage = ({data})=>{
      if(data.error) reject(new Error(data.error));
      else if(data.hash) resolve(data.hash);
      else onProgress?.(data.progress, data.bytes);
    };
    worker.postMessage(file);
  }).finally(()=>{
    signal.removeEventListener('abort', cancel);
    worker.terminate();
  });
}
