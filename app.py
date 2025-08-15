from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, login_required, logout_user, current_user, UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "ppt", "pptx", "zip", "rar"}

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-change-me"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "advisor_system.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# ------------------ Models ------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fullname = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    role = db.Column(db.String(20), nullable=False)  # 'student', 'advisor', 'admin'
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

class Project(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    type = db.Column(db.String(50), nullable=False, default="software")
    advisor_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    status = db.Column(db.String(20), default="in_progress")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class ProjectMember(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id"))
    student_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    role = db.Column(db.String(50), default="member")  # leader/member

class Appointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id"), nullable=False)
    advisor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    date = db.Column(db.DateTime, nullable=False)
    status = db.Column(db.String(20), default="pending")  # pending/confirmed/cancelled
    note = db.Column(db.Text)

class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id"), nullable=False)
    chapter = db.Column(db.String(50), nullable=False)
    file_path = db.Column(db.String(255))  # saved file path (optional)
    file_link = db.Column(db.String(255))  # external link (optional)
    uploaded_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)

# ------------------ Helpers ------------------
def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def role_required(*roles):
    def decorator(fn):
        from functools import wraps
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if current_user.role not in roles:
                flash("คุณไม่มีสิทธิ์เข้าถึงหน้านี้", "danger")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)
        return wrapper
    return decorator

# ------------------ Routes: Auth ------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        fullname = request.form["fullname"]
        email = request.form["email"].strip().lower()
        role = request.form["role"]
        password = request.form["password"]
        if User.query.filter_by(email=email).first():
            flash("อีเมลนี้มีผู้ใช้งานแล้ว", "warning")
            return redirect(url_for("register"))
        user = User(fullname=fullname, email=email, role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        flash("สมัครสมาชิกสำเร็จ กรุณาเข้าสู่ระบบ", "success")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user)
            flash("เข้าสู่ระบบสำเร็จ", "success")
            return redirect(url_for("dashboard"))
        flash("อีเมลหรือรหัสผ่านไม่ถูกต้อง", "danger")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("ออกจากระบบแล้ว", "info")
    return redirect(url_for("login"))

# ------------------ Routes: Main ------------------
@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("index.html")

@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "student":
        my_apps = Appointment.query.filter_by(student_id=current_user.id).order_by(Appointment.date.desc()).all()
        my_docs = Document.query.filter_by(uploaded_by=current_user.id).order_by(Document.uploaded_at.desc()).all()
        return render_template("student_dashboard.html", appointments=my_apps, documents=my_docs)
    elif current_user.role == "advisor":
        incoming = Appointment.query.filter_by(advisor_id=current_user.id).order_by(Appointment.date.desc()).all()
        return render_template("advisor_dashboard.html", appointments=incoming)
    else:
        # admin
        users = User.query.order_by(User.role.asc(), User.fullname.asc()).all()
        return render_template("admin_dashboard.html", users=users)

# ------------------ Routes: Appointments ------------------
@app.route("/appointments", methods=["GET", "POST"])
@login_required
def appointments():
    if request.method == "POST":
        project_id = int(request.form["project_id"])
        advisor_id = int(request.form["advisor_id"])
        date = datetime.strptime(request.form["date"], "%Y-%m-%dT%H:%M")
        note = request.form.get("note", "")
        # students can only create for themselves
        student_id = current_user.id
        ap = Appointment(project_id=project_id, advisor_id=advisor_id, student_id=student_id, date=date, note=note)
        db.session.add(ap)
        db.session.commit()
        flash("สร้างนัดหมายสำเร็จ", "success")
        return redirect(url_for("appointments"))
    # lists
    if current_user.role == "student":
        appts = Appointment.query.filter_by(student_id=current_user.id).order_by(Appointment.date.desc()).all()
    elif current_user.role == "advisor":
        appts = Appointment.query.filter_by(advisor_id=current_user.id).order_by(Appointment.date.desc()).all()
    else:
        appts = Appointment.query.order_by(Appointment.date.desc()).all()
    return render_template("appointments.html", appointments=appts)

@app.route("/appointments/<int:ap_id>/status/<string:action>", methods=["POST"])
@login_required
@role_required("advisor", "admin")
def appointment_status(ap_id, action):
    ap = Appointment.query.get_or_404(ap_id)
    if current_user.role == "advisor" and ap.advisor_id != current_user.id:
        flash("คุณไม่มีสิทธิ์จัดการนัดหมายนี้", "danger")
        return redirect(url_for("appointments"))
    if action not in {"confirm", "cancel"}:
        flash("คำสั่งไม่ถูกต้อง", "warning")
        return redirect(url_for("appointments"))
    ap.status = "confirmed" if action == "confirm" else "cancelled"
    db.session.commit()
    flash("อัปเดตสถานะนัดหมายแล้ว", "success")
    return redirect(url_for("appointments"))

# ------------------ Routes: Documents ------------------
@app.route("/documents", methods=["GET", "POST"])
@login_required
def documents():
    if request.method == "POST":
        project_id = int(request.form["project_id"])
        chapter = request.form["chapter"]
        file_link = request.form.get("file_link", "").strip() or None
        file_path = None
        file = request.files.get("file")
        if file and file.filename:
            filename = secure_filename(file.filename)
            if not allowed_file(filename):
                flash("ชนิดไฟล์ไม่อนุญาต", "danger")
                return redirect(url_for("documents"))
            os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
            save_name = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_{filename}"
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], save_name))
            file_path = save_name
        if not file_path and not file_link:
            flash("กรุณาอัปโหลดไฟล์หรือใส่ลิงก์อย่างน้อยหนึ่งอย่าง", "warning")
            return redirect(url_for("documents"))
        doc = Document(project_id=project_id, chapter=chapter, file_path=file_path, file_link=file_link, uploaded_by=current_user.id)
        db.session.add(doc)
        db.session.commit()
        flash("อัปโหลดเอกสารสำเร็จ", "success")
        return redirect(url_for("documents"))
    # lists
    if current_user.role == "student":
        docs = Document.query.filter_by(uploaded_by=current_user.id).order_by(Document.uploaded_at.desc()).all()
    elif current_user.role == "advisor":
        # show docs for projects advised by this advisor
        advised_ids = [p.id for p in Project.query.filter_by(advisor_id=current_user.id).all()]
        docs = Document.query.filter(Document.project_id.in_(advised_ids)).order_by(Document.uploaded_at.desc()).all()
    else:
        docs = Document.query.order_by(Document.uploaded_at.desc()).all()
    return render_template("documents.html", documents=docs)

@app.route("/uploads/<path:filename>")
@login_required
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=True)

# ------------------ Seed route (optional) ------------------
@app.route("/seed")
def seed():
    # Create tables
    db.create_all()
    if not User.query.filter_by(email="admin@example.com").first():
        admin = User(fullname="Admin", email="admin@example.com", role="admin")
        admin.set_password("admin1234")
        db.session.add(admin)
    if not User.query.filter_by(email="advisor@example.com").first():
        advisor = User(fullname="Advisor Alice", email="advisor@example.com", role="advisor")
        advisor.set_password("advisor1234")
        db.session.add(advisor)
    if not User.query.filter_by(email="student@example.com").first():
        student = User(fullname="Student Bob", email="student@example.com", role="student")
        student.set_password("student1234")
        db.session.add(student)
    db.session.commit()
    # sample project
    if not Project.query.first():
        adv = User.query.filter_by(role="advisor").first()
        prj = Project(title="Smart Queue System", type="software", advisor_id=adv.id, status="in_progress")
        db.session.add(prj)
        db.session.commit()
    return "Seeded! You can login: admin@example.com/admin1234, advisor@example.com/advisor1234, student@example.com/student1234"

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(host="0.0.0.0", port=10000)
