from flask import Flask, render_template, send_from_directory

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/robots.txt")
def robots_txt():
    return send_from_directory(app.static_folder, "robots.txt", mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    return send_from_directory(app.static_folder, "sitemap.xml", mimetype="application/xml")


@app.route("/google581fe1c16da73c42.html")
def google_verification():
    return send_from_directory(
        app.static_folder, "google581fe1c16da73c42.html", mimetype="text/html"
    )


if __name__ == "__main__":
    app.run(debug=True)