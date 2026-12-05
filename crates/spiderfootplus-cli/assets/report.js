
(function(){
 var root=document.documentElement, tb=document.getElementById('theme');
 function current(){return root.getAttribute('data-theme')||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')}
 function label(){tb.textContent=current()==='dark'?'Light':'Dark'}
 try{var saved=localStorage.getItem('bs-report-theme');if(saved)root.setAttribute('data-theme',saved)}catch(e){}
 label();
 tb.addEventListener('click',function(){var t=current()==='dark'?'light':'dark';root.setAttribute('data-theme',t);
  try{localStorage.setItem('bs-report-theme',t)}catch(e){};label()});
 matchMedia('(prefers-color-scheme: dark)').addEventListener('change',label);
 document.getElementById('print').addEventListener('click',function(){window.print()});

 var groups=[].slice.call(document.querySelectorAll('details.grp'));
 var ob=document.getElementById('openall');
 if(ob){ob.addEventListener('click',function(){var open=ob.textContent==='Expand all';
  groups.forEach(function(d){if(!d.classList.contains('hide'))d.open=open});ob.textContent=open?'Collapse all':'Expand all'})}
 var q=document.getElementById('q'), qn=document.getElementById('qn');
 if(q){q.addEventListener('input',function(){
  var t=q.value.trim().toLowerCase(), hits=0;
  groups.forEach(function(d){var any=0;
   [].forEach.call(d.querySelectorAll('tr'),function(r){var m=!t||r.textContent.toLowerCase().indexOf(t)>-1;
    r.classList.toggle('hide',!m);if(m)any++});
   d.classList.toggle('hide',!!t&&!any);if(t){d.open=any>0;hits+=any}});
  qn.textContent=t?hits+(hits===1?' match':' matches'):'';
 })}
 addEventListener('beforeprint',function(){groups.forEach(function(d){d.dataset.was=d.open?'1':'';d.open=true})});
 addEventListener('afterprint',function(){groups.forEach(function(d){d.open=!!d.dataset.was})});
})();
