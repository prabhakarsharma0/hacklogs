(()=> {
  const menu=document.getElementById('menu');
  const nav=document.getElementById('nav');
  if(menu&&nav){
    menu.addEventListener('click',()=>{
      const open=nav.classList.toggle('open');
      menu.setAttribute('aria-expanded',String(open));
      menu.textContent=open?'CLOSE −':'MENU +';
    });
    nav.addEventListener('click',event=>{
      if(event.target.closest('a')&&window.matchMedia('(max-width:760px)').matches){
        nav.classList.remove('open');
        menu.setAttribute('aria-expanded','false');
        menu.textContent='MENU +';
      }
    });
  }
  document.querySelectorAll('#year').forEach(node=>node.textContent=new Date().getFullYear());
  document.body.classList.add('motion-ready');
  const targets=[...document.querySelectorAll('main > article > *, main > section, main > .hero, main > .content')];
  targets.forEach((node,index)=>{
    if(node.matches('script,style'))return;
    node.classList.add('shared-reveal');
    node.style.transitionDelay=Math.min(index*55,330)+'ms';
  });
  const reduced=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if(!reduced&&'IntersectionObserver' in window){
    const observer=new IntersectionObserver(entries=>entries.forEach(entry=>{
      if(entry.isIntersecting){entry.target.classList.add('is-visible');observer.unobserve(entry.target);}
    }),{threshold:.08,rootMargin:'0px 0px -5% 0px'});
    targets.forEach(node=>observer.observe(node));
  }else targets.forEach(node=>node.classList.add('is-visible'));
})();