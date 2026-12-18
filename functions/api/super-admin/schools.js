
<!DOCTYPE html>
<html lang="bn">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Super Admin Dashboard</title>

<style>
*{box-sizing:border-box}
body{
 margin:0;
 font-family:Arial,sans-serif;
 background:#f1f5f9;
 color:#172b4d;
}
header{
 background:linear-gradient(120deg,#102a43,#176b87);
 color:white;
 padding:18px;
 display:flex;
 justify-content:space-between;
 align-items:center;
 flex-wrap:wrap;
 gap:10px;
}
header h2{margin:0;font-size:21px}
button{
 border:0;
 padding:10px 14px;
 border-radius:7px;
 cursor:pointer;
 font-weight:bold;
}
.logout{background:#ef4444;color:white}
.container{max-width:1200px;margin:auto;padding:16px}
.stats{
 display:grid;
 grid-template-columns:repeat(auto-fit,minmax(140px,1fr));
 gap:12px;
 margin-bottom:20px;
}
.stat{
 background:white;
 padding:18px;
 border-radius:10px;
 box-shadow:0 2px 8px #00000010;
}
.stat h3{margin:0 0 8px;font-size:14px;color:#64748b}
.stat strong{font-size:25px}
.card{
 background:white;
 padding:18px;
 border-radius:10px;
 margin-bottom:18px;
 box-shadow:0 2px 8px #00000010;
}
h3{margin-top:0}
input,select{
 width:100%;
 padding:11px;
 border:1px solid #cbd5e1;
 border-radius:7px;
 margin:6px 0 12px;
 font-size:15px;
}
label{font-weight:bold;font-size:14px}
.primary{background:#176b87;color:white}
.success{background:#16a34a;color:white}
.danger{background:#dc2626;color:white}
.warning{background:#f59e0b;color:#111827}
.secondary{background:#64748b;color:white}
.info{background:#2563eb;color:white}
.actions{
 display:flex;
 flex-wrap:wrap;
 gap:6px;
}
.actions button{font-size:12px;padding:8px}
.table-wrap{overflow-x:auto}
table{
 width:100%;
 border-collapse:collapse;
 min-width:850px;
}
th,td{
 padding:11px;
 border-bottom:1px solid #e2e8f0;
 text-align:left;
 font-size:14px;
}
th{background:#f8fafc}
.status{
 display:inline-block;
 padding:5px 9px;
 border-radius:20px;
 font-size:12px;
 font-weight:bold;
}
.pending{background:#fef3c7;color:#92400e}
.approved{background:#dcfce7;color:#166534}
.rejected{background:#fee2e2;color:#991b1b}
.suspended{background:#e0e7ff;color:#3730a3}
.message{
 padding:12px;
 margin:10px 0;
 border-radius:7px;
 display:none;
}
.error{background:#fee2e2;color:#991b1b}
.ok{background:#dcfce7;color:#166534}
.section-title{
 display:flex;
 justify-content:space-between;
 align-items:center;
 flex-wrap:wrap;
 gap:10px;
}
.hidden{display:none}
.small{font-size:12px;color:#64748b}
</style>
</head>

<body>

<header>
 <div>
  <h2>School Management System</h2>
  <div>Super Admin – Master Control Panel</div>
 </div>
 <button class="logout" onclick="logout()">Logout</button>
</header>

<div class="container">

 <div id="message" class="message"></div>

 <div class="stats">
  <div class="stat"><h3>মোট স্কুল</h3><strong id="total">0</strong></div>
  <div class="stat"><h3>অনুমোদিত</h3><strong id="approved">0</strong></div>
  <div class="stat"><h3>অপেক্ষমাণ</h3><strong id="pending">0</strong></div>
  <div class="stat"><h3>বাতিল</h3><strong id="rejected">0</strong></div>
  <div class="stat"><h3>স্থগিত</h3><strong id="suspended">0</strong></div>
 </div>

 <div class="card">
  <div class="section-title">
   <h3>নতুন স্কুল নিবন্ধন</h3>
   <button class="primary" onclick="showSchoolForm()">নতুন স্কুল যোগ করুন</button>
  </div>

  <form id="schoolForm" class="hidden">
   <input type="hidden" id="schoolId">

   <label>EIIN নম্বর (৬ ডিজিট)</label>
   <input id="eiin" maxlength="6" inputmode="numeric" required>

   <label>স্কুলের নাম</label>
   <input id="schoolName" required>

   <label>স্কুলের ঠিকানা</label>
   <input id="address" required>

   <label>প্রধান শিক্ষকের নাম</label>
   <input id="headTeacher">

   <label>মোবাইল নম্বর</label>
   <input id="mobile" inputmode="tel">

   <label>ইমেইল</label>
   <input id="email" type="email">

   <button class="primary" type="submit" id="saveSchool">স্কুল সংরক্ষণ করুন</button>
   <button class="secondary" type="button" onclick="resetSchoolForm()">বাতিল</button>
  </form>
 </div>

 <div class="card">
  <h3>স্কুল Admin তৈরি করুন</h3>
  <form id="adminForm">
   <label>স্কুল নির্বাচন করুন</label>
   <select id="adminSchool" required>
    <option value="">স্কুল নির্বাচন করুন</option>
   </select>

   <label>Admin Username</label>
   <input id="adminUsername" required>

   <label>Password</label>
   <input id="adminPassword" type="password" minlength="6" required>

   <button class="primary" type="submit">Admin তৈরি করুন</button>
  </form>
 </div>

 <div class="card">
  <div class="section-title">
   <h3>নিবন্ধিত স্কুলের তালিকা</h3>
   <button class="info" onclick="loadSchools()">Refresh</button>
  </div>

  <input id="search" placeholder="স্কুলের নাম / EIIN / ঠিকানা দিয়ে খুঁজুন" oninput="renderSchools()">

  <div class="table-wrap">
   <table>
    <thead>
     <tr>
      <th>ক্রমিক</th>
      <th>EIIN</th>
      <th>স্কুলের নাম</th>
      <th>ঠিকানা</th>
      <th>মোবাইল</th>
      <th>স্ট্যাটাস</th>
      <th>ব্যবস্থাপনা</th>
     </tr>
    </thead>
    <tbody id="schoolList">
     <tr><td colspan="7">লোড হচ্ছে...</td></tr>
    </tbody>
   </table>
  </div>
 </div>

</div>

<script>
const API="/api/super-admin/schools";
const ADMIN_API="/api/super-admin/school-admin";
let schools=[];

async function request(url,options={}){
 const response=await fetch(url,{
  credentials:"include",
  ...options,
  headers:{
   "Content-Type":"application/json",
   ...(options.headers||{})
  }
 });

 let data={};
 try{data=await response.json()}catch(e){}

 if(!response.ok){
  throw new Error(data.message||data.error||"সার্ভার থেকে তথ্য পাওয়া যায়নি");
 }

 if(data.success===false){
  throw new Error(data.message||"অনুরোধটি সম্পন্ন হয়নি");
 }

 return data;
}

function showMessage(text,type="ok"){
 const box=document.getElementById("message");
 box.textContent=text;
 box.className="message "+(type==="error"?"error":"ok");
 box.style.display="block";
 window.scrollTo({top:0,behavior:"smooth"});
}

function getSchoolArray(data){
 if(Array.isArray(data))return data;
 if(Array.isArray(data.schools))return data.schools;
 if(Array.isArray(data.data))return data.data;
 return [];
}

async function checkAccess(){
 try{
  const data=await request("/api/admin/verify",{method:"GET"});
  const role=data.role||data.user?.role||data.admin?.role;

  if(role && role!=="super_admin"){
   location.href="/login.html";
   return false;
  }
  return true;
 }catch(error){
  location.href="/login.html";
  return false;
 }
}

async function loadSchools(){
 const tbody=document.getElementById("schoolList");
 tbody.innerHTML='<tr><td colspan="7">লোড হচ্ছে...</td></tr>';

 try{
  const data=await request(API,{method:"GET"});
  schools=getSchoolArray(data);

  updateStats();
  renderSchools();
  updateAdminSchoolList();

 }catch(error){
  tbody.innerHTML='<tr><td colspan="7">স্কুলের তালিকা লোড হয়নি: '+escapeHTML(error.message)+'</td></tr>';
  showMessage(error.message,"error");
 }
}

function updateStats(){
 document.getElementById("total").textContent=schools.length;
 document.getElementById("approved").textContent=schools.filter(s=>s.status==="approved").length;
 document.getElementById("pending").textContent=schools.filter(s=>s.status==="pending").length;
 document.getElementById("rejected").textContent=schools.filter(s=>s.status==="rejected").length;
 document.getElementById("suspended").textContent=schools.filter(s=>s.status==="suspended").length;
}

function statusHTML(status){
 const names={
  pending:"অপেক্ষমাণ",
  approved:"অনুমোদিত",
  rejected:"বাতিল",
  suspended:"স্থগিত"
 };
 return '<span class="status '+escapeHTML(status)+'">'+
 escapeHTML(names[status]||status||"অজানা")+'</span>';
}

function renderSchools(){
 const tbody=document.getElementById("schoolList");
 const term=document.getElementById("search").value.toLowerCase().trim();

 const filtered=schools.filter(s=>
  String(s.eiin||"").toLowerCase().includes(term)||
  String(s.school_name||"").toLowerCase().includes(term)||
  String(s.address||"").toLowerCase().includes(term)
 );

 if(!filtered.length){
  tbody.innerHTML='<tr><td colspan="7">কোনো স্কুল পাওয়া যায়নি।</td></tr>';
  return;
 }

 tbody.innerHTML=filtered.map((s,index)=>{
  let buttons="";

  if(s.status!=="approved"){
   buttons+='<button class="success" onclick="changeStatus('+Number(s.id)+',\'approved\')">Approve</button>';
  }

  if(s.status!=="rejected"){
   buttons+='<button class="danger" onclick="changeStatus('+Number(s.id)+',\'rejected\')">Reject / Cancel</button>';
  }

  if(s.status==="approved"){
   buttons+='<button class="warning" onclick="changeStatus('+Number(s.id)+',\'suspended\')">Suspend</button>';
  }

  if(s.status==="suspended"){
   buttons+='<button class="success" onclick="changeStatus('+Number(s.id)+',\'approved\')">Activate</button>';
  }

  buttons+='<button class="info" onclick="editSchool('+Number(s.id)+')">Edit</button>';
  buttons+='<button class="danger" onclick="deleteSchool('+Number(s.id)+')">Delete</button>';

  return `
   <tr>
    <td>${index+1}</td>
    <td>${escapeHTML(s.eiin)}</td>
    <td>${escapeHTML(s.school_name)}</td>
    <td>${escapeHTML(s.address)}</td>
    <td>${escapeHTML(s.contact_mobile||"")}</td>
    <td>${statusHTML(s.status)}</td>
    <td><div class="actions">${buttons}</div></td>
   </tr>
  `;
 }).join("");
}

function escapeHTML(value){
 return String(value??"").replace(/[&<>"']/g,char=>({
  "&":"&amp;",
  "<":"&lt;",
  ">":"&gt;",
  '"':"&quot;",
  "'":"&#39;"
 }[char]));
}

function showSchoolForm(){
 document.getElementById("schoolForm").classList.remove("hidden");
 document.getElementById("schoolForm").scrollIntoView({behavior:"smooth"});
}

function resetSchoolForm(){
 document.getElementById("schoolForm").reset();
 document.getElementById("schoolId").value="";
 document.getElementById("saveSchool").textContent="স্কুল সংরক্ষণ করুন";
 document.getElementById("schoolForm").classList.add("hidden");
}

function editSchool(id){
 const s=schools.find(item=>Number(item.id)===Number(id));
 if(!s)return;

 document.getElementById("schoolId").value=s.id;
 document.getElementById("eiin").value=s.eiin||"";
 document.getElementById("schoolName").value=s.school_name||"";
 document.getElementById("address").value=s.address||"";
 document.getElementById("headTeacher").value=s.head_teacher_name||"";
 document.getElementById("mobile").value=s.contact_mobile||"";
 document.getElementById("email").value=s.email||"";

 document.getElementById("saveSchool").textContent="পরিবর্তন সংরক্ষণ করুন";
 showSchoolForm();
}

document.getElementById("schoolForm").addEventListener("submit",async function(e){
 e.preventDefault();

 const id=document.getElementById("schoolId").value;
 const eiin=document.getElementById("eiin").value.trim();

 if(!/^\d{6}$/.test(eiin)){
  showMessage("EIIN অবশ্যই ৬ ডিজিটের হতে হবে","error");
  return;
 }

 const payload={
  eiin,
  school_name:document.getElementById("schoolName").value.trim(),
  address:document.getElementById("address").value.trim(),
  head_teacher_name:document.getElementById("headTeacher").value.trim(),
  contact_mobile:document.getElementById("mobile").value.trim(),
  email:document.getElementById("email").value.trim()
 };

 try{
  if(id){
   await request(API,{
    method:"PUT",
    body:JSON.stringify({...payload,id:Number(id)})
   });
   showMessage("স্কুলের তথ্য পরিবর্তন হয়েছে");
  }else{
   await request(API,{
    method:"POST",
    body:JSON.stringify(payload)
   });
   showMessage("নতুন স্কুল নিবন্ধন হয়েছে");
  }

  resetSchoolForm();
  await loadSchools();

 }catch(error){
  showMessage(error.message,"error");
 }
});

async function changeStatus(id,status){
 const labels={
  approved:"অনুমোদন",
  rejected:"বাতিল",
  suspended:"স্থগিত"
 };

 if(!confirm("আপনি কি স্কুলটির "+labels[status]+" করতে চান?"))return;

 try{
  await request(API,{
   method:"PATCH",
   body:JSON.stringify({id:Number(id),status})
  });

  showMessage("স্কুলের স্ট্যাটাস পরিবর্তন হয়েছে");
  await loadSchools();

 }catch(error){
  showMessage(error.message,"error");
 }
}

async function deleteSchool(id){
 if(!confirm("সতর্কতা: আপনি কি এই স্কুলটি স্থায়ীভাবে Delete করতে চান?"))return;

 try{
  await request(API,{
   method:"DELETE",
   body:JSON.stringify({id:Number(id)})
  });

  showMessage("স্কুল Delete করা হয়েছে");
  await loadSchools();

 }catch(error){
  showMessage(error.message,"error");
 }
}

function updateAdminSchoolList(){
 const select=document.getElementById("adminSchool");
 select.innerHTML='<option value="">স্কুল নির্বাচন করুন</option>';

 schools.filter(s=>s.status==="approved").forEach(s=>{
  const option=document.createElement("option");
  option.value=s.id;
  option.textContent=s.school_name+" (EIIN: "+s.eiin+")";
  select.appendChild(option);
 });
}

document.getElementById("adminForm").addEventListener("submit",async function(e){
 e.preventDefault();

 const school_id=document.getElementById("adminSchool").value;
 const username=document.getElementById("adminUsername").value.trim();
 const password=document.getElementById("adminPassword").value;

 if(!school_id){
  showMessage("আগে স্কুল নির্বাচন করুন","error");
  return;
 }

 if(password.length<6){
  showMessage("Password কমপক্ষে ৬ অক্ষরের হতে হবে","error");
  return;
 }

 try{
  await request(ADMIN_API,{
   method:"POST",
   body:JSON.stringify({
    school_id:Number(school_id),
    username,
    password
   })
  });

  showMessage("স্কুল Admin তৈরি হয়েছে");
  document.getElementById("adminForm").reset();

 }catch(error){
  showMessage(error.message,"error");
 }
});

async function logout(){
 if(!confirm("আপনি কি Logout করতে চান?"))return;

 try{
  await fetch("/api/admin/logout",{
   method:"POST",
   credentials:"include"
  });
 }catch(e){}

 location.href="/login.html";
}

(async function init(){
 const allowed=await checkAccess();
 if(allowed)await loadSchools();
})();
</script>

</body>
</html>
