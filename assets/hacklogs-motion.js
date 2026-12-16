/* HackLogs Motion Engine
 * Libraries: Lenis (smooth native scroll), GSAP + ScrollTrigger (scroll choreography),
 * Vanta.NET + Three.js (desktop hero atmosphere).
 * React Bits influence is implemented as native CSS/JS micro-interactions; no React runtime
 * or React Bits component source is bundled into this static HTML site.
 */
(()=> {
 'use strict';
 if(window.__HACKLOGS_MOTION__)return;
 window.__HACKLOGS_MOTION__=true;
 const reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
 const saveData=!!(navigator.connection&&navigator.connection.saveData);
 const finePointer=window.matchMedia('(pointer: fine)').matches;
 const desktop=window.matchMedia('(min-width: 900px)').matches;
 const canAnimate=!reduced&&!saveData;
 const loadScript=(src)=>new Promise((resolve,reject)=>{
   const existing=[...document.scripts].find(s=>s.src===src);
   if(existing){if(existing.dataset.loaded==='true')return resolve();existing.addEventListener('load',resolve,{once:true});existing.addEventListener('error',reject,{once:true});return;}
   const script=document.createElement('script');script.src=src;script.async=true;script.crossOrigin='anonymous';
   script.onload=()=>{script.dataset.loaded='true';resolve();};script.onerror=()=>reject(new Error('Could not load '+src));
   document.head.appendChild(script);
 });
 const markMotionCards=()=>{
   document.querySelectorAll('.hl-service-tile,.tool-card,.home-cve-card,#reports>.card,.cards>.card,.hl-feature-card').forEach(card=>{
     card.setAttribute('data-motion-card','');
     if(card.dataset.motionPointerBound)return;
     card.dataset.motionPointerBound='true';
     card.addEventListener('pointermove',event=>{
       const r=card.getBoundingClientRect();
       card.style.setProperty('--motion-x',(event.clientX-r.left)+'px');
       card.style.setProperty('--motion-y',(event.clientY-r.top)+'px');
     },{passive:true});
   });
 };
 const initVanta=async()=>{
   const el=document.getElementById('hacklogs-vanta');
   if(!el||!canAnimate||!desktop||!finePointer||saveData)return;
   try{
     await loadScript('https://cdnjs.cloudflare.com/ajax/libs/three.js/r134/three.min.js');
     await loadScript('https://cdn.jsdelivr.net/npm/vanta@0.5.24/dist/vanta.net.min.js');
     if(!window.VANTA||!window.VANTA.NET||!el.isConnected)return;
     window.__HACKLOGS_VANTA__=window.VANTA.NET({
       el,THREE:window.THREE,mouseControls:true,touchControls:false,gyroControls:false,
       minHeight:260,minWidth:300,scale:1,scaleMobile:1,
       color:0x9fce55,backgroundColor:0x101614,points:7.5,maxDistance:19,spacing:19,
       showDots:false
     });
   }catch(error){el.remove();console.warn('[HackLogs motion] Vanta unavailable; keeping static hero.',error);}
 };
 const initGsap=async()=>{
   if(!canAnimate)return;
   try{
     await loadScript('https://cdn.jsdelivr.net/npm/gsap@3.15.1/dist/gsap.min.js');
     await loadScript('https://cdn.jsdelivr.net/npm/gsap@3.15.1/dist/ScrollTrigger.min.js');
     if(!window.gsap||!window.ScrollTrigger)return;
     const gsap=window.gsap,ST=window.ScrollTrigger;
     gsap.registerPlugin(ST);
     let lenis=null;
     if(finePointer&&desktop){
       try{
         await loadScript('https://unpkg.com/lenis@1.3.30/dist/lenis.min.js');
         if(window.Lenis){
           lenis=new window.Lenis({lerp:.085,smoothWheel:true,anchors:true,autoRaf:false,orientation:'vertical',gestureOrientation:'vertical'});
           lenis.on('scroll',ST.update);
           gsap.ticker.add(time=>lenis.raf(time*1000));
           gsap.ticker.lagSmoothing(0);
           window.__HACKLOGS_LENIS__=lenis;
         }
       }catch(error){console.warn('[HackLogs motion] Lenis unavailable; native scrolling retained.',error);}
     }
     const revealTargets=new Set();
     document.querySelectorAll('.hl-section-head,.tools-hero-copy,.tools-console,.article-header,.article-body>section,.page-hero,.process-step,.about-card,.contact-card').forEach(el=>revealTargets.add(el));
     document.querySelectorAll('.reveal').forEach(section=>{
       const heading=section.querySelector('.hl-section-head,h2,h3');
       if(heading)revealTargets.add(heading);
     });
     revealTargets.forEach(el=>{
       if(!el.isConnected||el.dataset.motionRevealed)return;
       el.dataset.motionRevealed='true';
       gsap.fromTo(el,{autoAlpha:0,y:26},{autoAlpha:1,y:0,duration:.78,ease:'power3.out',
         scrollTrigger:{trigger:el,start:'top 91%',once:true,fastScrollEnd:true},
         clearProps:'opacity,visibility,transform'
       });
     });
     // A measured, staggered lift for groups of cards.
     document.querySelectorAll('.hl-service-grid,.tools-grid,.home-cve-grid,.cards,#reports').forEach(grid=>{
       const children=[...grid.children].filter(el=>el.matches('.hl-service-tile,.tool-card,.home-cve-card,.card'));
       if(children.length<2)return;
       gsap.fromTo(children,{y:22,autoAlpha:0},{y:0,autoAlpha:1,duration:.62,stagger:.09,ease:'power2.out',
         scrollTrigger:{trigger:grid,start:'top 88%',once:true,fastScrollEnd:true},
         clearProps:'opacity,visibility,transform'
       });
     });
     // Homepage ticker is animated by native CSS, not by an optional CDN script.
     // A short two-line hero entrance; content remains visible if GSAP is unavailable.
     const hero=document.querySelector('.hacklogs-home .hero h1');
     if(hero){
       const lines=[...hero.querySelectorAll('span')];
       gsap.fromTo(hero,{y:18,autoAlpha:0},{y:0,autoAlpha:1,duration:.85,ease:'power3.out',delay:.08,clearProps:'opacity,visibility,transform'});
       if(lines.length)gsap.fromTo(lines,{y:12},{y:0,duration:.8,ease:'power3.out',delay:.22});
     }
     ST.refresh();
     window.__HACKLOGS_GSAP__=gsap;
   }catch(error){console.warn('[HackLogs motion] GSAP unavailable; content remains visible.',error);}
 };
 const initNativeReveals=()=>{
   if(reduced||!("IntersectionObserver"in window))return;
   const selector="main .reveal,main .hl-section-head,main .step,main .report,main .hl-work-card,main .hl-service-tile,main .home-cve-card,main .tool-card,main #reports>.card,.article-header,.comments-section";
   const targets=[...document.querySelectorAll(selector)].filter(el=>!el.dataset.hlMotionSeen);
   if(!targets.length)return;
   const observer=new IntersectionObserver(entries=>{
     entries.forEach(entry=>{
       if(!entry.isIntersecting)return;
       entry.target.dataset.hlMotionState="visible";
       entry.target.dataset.hlMotionSeen="true";
       observer.unobserve(entry.target);
     });
   },{threshold:.08,rootMargin:"0px 0px -4% 0px"});
   targets.forEach((el,index)=>{
     const rect=el.getBoundingClientRect();
     if(rect.top<window.innerHeight*.92){
       el.dataset.hlMotionState="visible";
       el.dataset.hlMotionSeen="true";
     }else{
       el.dataset.hlMotionState="pending";
       el.style.setProperty("--hl-motion-delay",Math.min(index%6,5)*65+"ms");
       observer.observe(el);
     }
   });
 };
 const start=()=>{
   markMotionCards();
   initNativeReveals();
   if(!canAnimate)return;
   document.documentElement.classList.add("hl-native-motion");
   initVanta();
   initGsap();
 };
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
 window.addEventListener('pagehide',()=>{
   try{window.__HACKLOGS_LENIS__?.destroy();window.__HACKLOGS_VANTA__?.destroy();window.__HACKLOGS_GSAP__?.killTweensOf('*');}catch(_){}
 },{once:true});
})();